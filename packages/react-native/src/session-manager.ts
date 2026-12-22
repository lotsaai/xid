import {
  NativeIdTokenError,
  verifyNativeIdToken,
  type NativeIdTokenClaims,
  type VerifyNativeIdTokenInput,
} from './id-token'
import type { TokenCache } from './token-cache'
import { clearTokenSet, isSessionPending, readTokenSet, saveTokenSet } from './token-exchange'
import type { StoredTokenSet, TokenSet } from './token-exchange'

const sessionMutationTails = new Map<TokenCache | string, Promise<void>>()

type SessionManagerOptions = Omit<VerifyNativeIdTokenInput, 'expectedNonce'> & {
  tokenCache: TokenCache
}

export class XidSessionManager {
  readonly #tokenCache: TokenCache

  readonly #trust: Omit<VerifyNativeIdTokenInput, 'expectedNonce'>

  constructor({ tokenCache, ...trust }: SessionManagerOptions) {
    this.#tokenCache = tokenCache
    this.#trust = trust
  }

  /**
   * Returns the verified session, or null after clearing a definitively invalid one. Throws
   * NativeIdTokenError with kind `unavailable` and keeps the stored record when verification cannot
   * run now, so a later restore can verify it.
   */
  async restore(): Promise<StoredTokenSet | null> {
    return this.#withExclusiveMutation(async () => {
      const stored = await readTokenSet(this.#tokenCache)
      if (stored?.idToken && stored.expiresAt > Date.now()) {
        let claims: NativeIdTokenClaims
        try {
          claims = await verifyNativeIdToken(stored.idToken, this.#trust)
        } catch (error) {
          if (!(error instanceof NativeIdTokenError) || error.kind !== 'invalid') throw error
          await this.#clearUnsafe()
          return null
        }
        if (claims.sub === stored.claims?.sub && claims.sid === stored.claims.sid) {
          return { ...stored, claims }
        }
      }
      if (stored || (await isSessionPending(this.#tokenCache))) {
        await this.#clearUnsafe()
      }
      return null
    })
  }

  async getAccessToken(): Promise<string | null> {
    return (await this.restore())?.accessToken ?? null
  }

  async commitAuthorizationSession(tokens: TokenSet): Promise<StoredTokenSet> {
    return this.#withExclusiveMutation(async () => {
      if (!tokens.idToken)
        throw new Error('[xid-kit/react-native] Authorization session requires an ID token.')
      const claims = await verifyNativeIdToken(tokens.idToken, this.#trust)
      await saveTokenSet(this.#tokenCache, { ...tokens, claims })
      const stored = await readTokenSet(this.#tokenCache)
      if (!stored) {
        throw new Error('[xid-kit/react-native] Unable to commit the authorization session.')
      }
      return stored
    })
  }

  async clear(): Promise<void> {
    await this.#withExclusiveMutation(() => this.#clearUnsafe())
  }

  async signOut(): Promise<void> {
    await this.#withExclusiveMutation(() => this.#clearUnsafe())
  }

  #coordinationKey(): TokenCache | string {
    return this.#tokenCache.coordinationNamespace ?? this.#tokenCache
  }

  async #clearUnsafe(): Promise<void> {
    const cleared = await clearTokenSet(this.#tokenCache)
    if (!cleared) {
      throw new Error('[xid-kit/react-native] Unable to clear the local session.')
    }
  }

  async #withExclusiveMutation<T>(operation: () => Promise<T>): Promise<T> {
    const coordinationKey = this.#coordinationKey()
    const previous = sessionMutationTails.get(coordinationKey) ?? Promise.resolve()
    let release: () => void = () => undefined
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const tail = previous.then(
      () => gate,
      () => gate,
    )
    sessionMutationTails.set(coordinationKey, tail)

    await previous.catch(() => undefined)
    try {
      return await operation()
    } finally {
      release()
      if (sessionMutationTails.get(coordinationKey) === tail) {
        sessionMutationTails.delete(coordinationKey)
      }
    }
  }
}
