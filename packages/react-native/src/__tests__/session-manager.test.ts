import { describe, expect, it, vi } from 'vitest'

import { NativeIdTokenError } from '../id-token'

import type { TokenCache } from '../token-cache'
import { saveTokenSet, TOKEN_KEYS } from '../token-exchange'
import { XidSessionManager as Manager } from '../session-manager'
import { makeMlDsaKey, mintToken } from '../../../core/src/__tests__/xid-jwt-fixture'

const issuer = 'https://session.xid.example'
const clientId = 'client_native'
const key = await makeMlDsaKey('native-session')
const fetcher: typeof fetch = async (input) =>
  String(input).endsWith('/jwks')
    ? Response.json({ keys: [key.publicJwk] })
    : Response.json({ issuer, jwks_uri: `${issuer}/jwks` })

function sessionManager(options: { tokenCache: TokenCache; fetcher?: typeof fetch }) {
  return new Manager({ fetcher, ...options, issuer, clientId })
}

async function sessionTokens(accessToken: string, signer = key, overrides = {}) {
  const iat = Math.floor(Date.now() / 1000)
  const claims = {
    iss: issuer,
    aud: clientId,
    sub: 'native_user',
    sid: 'session',
    iat,
    exp: iat + 3600,
    ...overrides,
  }
  return { accessToken, idToken: await mintToken(signer, claims, 'JWT'), expiresIn: 3600, claims }
}

function switchableFetcher(): { fetcher: typeof fetch; online: { value: boolean } } {
  const online = { value: false }
  return {
    online,
    fetcher: async (input, init) => {
      if (!online.value) throw new TypeError('Network request failed')
      return fetcher(input, init)
    },
  }
}

function makeCache(): TokenCache & { store: Map<string, string> } {
  const store = new Map<string, string>()
  return {
    store,
    getToken: async (key) => store.get(key) ?? null,
    saveToken: async (key, value) => {
      store.set(key, value)
    },
    deleteToken: async (key) => {
      store.delete(key)
    },
  }
}

function makeSharedCacheWrappers(): [TokenCache & { store: Map<string, string> }, TokenCache] {
  const store = new Map<string, string>()
  const createWrapper = (): TokenCache => ({
    coordinationNamespace: 'shared-secure-store',
    getToken: async (key) => store.get(key) ?? null,
    saveToken: async (key, value) => {
      store.set(key, value)
    },
    deleteToken: async (key) => {
      store.delete(key)
    },
  })
  const first = createWrapper()
  return [Object.assign(first, { store }), createWrapper()]
}

describe('XidSessionManager', () => {
  it('restores a fresh authorization-code session after restart', async () => {
    const cache = makeCache()
    await saveTokenSet(cache, await sessionTokens('at.persisted'))

    const firstManager = sessionManager({ tokenCache: cache })
    await expect(firstManager.restore()).resolves.toMatchObject({
      accessToken: 'at.persisted',
    })

    const restartedManager = sessionManager({ tokenCache: cache })
    await expect(restartedManager.getAccessToken()).resolves.toBe('at.persisted')
  })

  it('clears an expired session and legacy refresh storage without a network request', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-07-29T00:00:00Z'))
    try {
      const cache = makeCache()
      await saveTokenSet(cache, {
        accessToken: 'at.expired',
        idToken: null,
        expiresIn: 1,
      })
      cache.store.set(TOKEN_KEYS.legacyRefreshToken, 'legacy-only')
      vi.advanceTimersByTime(1_001)
      const fetchSpy = vi.spyOn(globalThis, 'fetch')

      const manager = sessionManager({ tokenCache: cache })

      await expect(manager.restore()).resolves.toBeNull()
      expect(fetchSpy).not.toHaveBeenCalled()
      expect(cache.store.size).toBe(0)
    } finally {
      vi.useRealTimers()
      vi.restoreAllMocks()
    }
  })

  it('signs out by clearing local and legacy state without a revoke request', async () => {
    const cache = makeCache()
    await saveTokenSet(cache, {
      accessToken: 'at.persisted',
      idToken: null,
      expiresIn: 3600,
    })
    cache.store.set(TOKEN_KEYS.legacyRefreshToken, 'legacy-only')
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    const manager = sessionManager({ tokenCache: cache })

    await expect(manager.signOut()).resolves.toBeUndefined()

    expect(fetchSpy).not.toHaveBeenCalled()
    expect(cache.store.size).toBe(0)
    vi.restoreAllMocks()
  })

  it('serializes authorization commit and clear across wrappers for one storage namespace', async () => {
    const [firstCache, secondCache] = makeSharedCacheWrappers()
    let releaseSessionWrite: () => void = () => undefined
    const sessionWriteGate = new Promise<void>((resolve) => {
      releaseSessionWrite = resolve
    })
    const originalSave = firstCache.saveToken
    firstCache.saveToken = async (key, value) => {
      if (key === TOKEN_KEYS.session) await sessionWriteGate
      await originalSave(key, value)
    }

    const firstManager = sessionManager({ tokenCache: firstCache })
    const secondManager = sessionManager({ tokenCache: secondCache })
    const commit = firstManager.commitAuthorizationSession(await sessionTokens('at.new'))
    const clear = secondManager.clear()

    releaseSessionWrite()
    await commit
    await clear

    await expect(firstManager.restore()).resolves.toBeNull()
    expect(firstCache.store.size).toBe(0)
  })

  it('keeps the stored session while offline and restores it once verification succeeds', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      const cache = makeCache()
      await saveTokenSet(cache, await sessionTokens('at.offline'))
      const stored = new Map(cache.store)
      const network = switchableFetcher()
      const manager = sessionManager({ tokenCache: cache, fetcher: network.fetcher })

      const offline = await manager.restore().catch((error: unknown) => error)
      expect(offline).toBeInstanceOf(NativeIdTokenError)
      expect(offline).toMatchObject({ kind: 'unavailable', reason: 'key_resolution' })
      // A retry inside the core refresh cooldown is still unavailable, not invalid.
      network.online.value = true
      await expect(manager.getAccessToken()).rejects.toMatchObject({ kind: 'unavailable' })
      expect(cache.store).toEqual(stored)

      vi.advanceTimersByTime(6_000)
      await expect(manager.getAccessToken()).resolves.toBe('at.offline')
      expect(cache.store).toEqual(stored)
    } finally {
      vi.useRealTimers()
    }
  })

  it('keeps the stored session when its signing key is not published yet', async () => {
    const cache = makeCache()
    await saveTokenSet(cache, await sessionTokens('at.unknown-kid', await makeMlDsaKey('rotated')))
    const stored = new Map(cache.store)
    const manager = sessionManager({ tokenCache: cache })

    await expect(manager.restore()).rejects.toMatchObject({
      kind: 'unavailable',
      reason: 'unknown_kid',
    })
    expect(cache.store).toEqual(stored)
  })

  it('clears a stored session that is definitively invalid', async () => {
    const forged = await makeMlDsaKey('native-session')
    const now = Math.floor(Date.now() / 1000)
    const cases = [
      await sessionTokens('at.bad-signature', forged),
      await sessionTokens('at.expired-id-token', key, { iat: now - 7200, exp: now - 3600 }),
      await sessionTokens('at.wrong-audience', key, { aud: 'other_client' }),
      {
        ...(await sessionTokens('at.subject-mismatch')),
        claims: {
          iss: issuer,
          aud: clientId,
          sub: 'other_user',
          sid: 'session',
          iat: now,
          exp: now + 3600,
        },
      },
    ]
    for (const tokens of cases) {
      const cache = makeCache()
      await saveTokenSet(cache, tokens)
      await expect(sessionManager({ tokenCache: cache }).restore()).resolves.toBeNull()
      expect(cache.store.size).toBe(0)
    }
  })
})
