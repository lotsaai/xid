import { describe, expect, it } from 'vitest'

import { createMemoryKeychainAdapter } from '../keychain'
import { createXidTauriClient } from '../client'
import { makeTokenFetcher, TOKEN } from './session-fixture'

function trackFetches(serve: typeof fetch) {
  let count = 0
  const fetcher: typeof fetch = async (input, init) => {
    count++
    return serve(input, init)
  }
  return { fetcher, count: () => count }
}

const BASE_OPTIONS = {
  issuer: 'https://xid.dev',
  clientId: 'client_test',
  redirectUri: 'myapp://auth/callback',
  keychain: createMemoryKeychainAdapter(),
  now: () => 1_000_000,
}

function makeCallbackUrl(code: string, state: string): string {
  return `myapp://auth/callback?code=${code}&state=${encodeURIComponent(state)}`
}

async function signInFully(client: ReturnType<typeof createXidTauriClient>): Promise<void> {
  const state = (await client.signIn()).searchParams.get('state') ?? ''
  await client.handleRedirect(makeCallbackUrl('code', state))
}

describe('createXidTauriClient.getSession', () => {
  it('returns null when not signed in', async () => {
    const client = createXidTauriClient({ ...BASE_OPTIONS })

    expect(await client.getSession()).toBeNull()
  })

  it('returns a TauriSession after successful sign-in', async () => {
    const keychain = createMemoryKeychainAdapter()
    const client = createXidTauriClient({ ...BASE_OPTIONS, keychain, fetcher: makeTokenFetcher() })

    await signInFully(client)

    const session = await client.getSession()
    expect(session).not.toBeNull()
    expect(session).toMatchObject({ userId: 'tauri_user', accessToken: TOKEN })
  })
})

describe('createXidTauriClient.getAccessToken', () => {
  it('does not trust previously stored tokens that fail signature verification', async () => {
    const keychain = createMemoryKeychainAdapter()
    const client = createXidTauriClient({ ...BASE_OPTIONS, keychain, fetcher: makeTokenFetcher() })
    await signInFully(client)
    const [header, payload, signature] = TOKEN.split('.')
    await keychain.setItem(
      'xid.access_token',
      `${header}.${payload}.${signature?.[0] === 'A' ? 'B' : 'A'}${signature?.slice(1)}`,
    )
    expect(await client.getSession()).toBeNull()
    expect(await keychain.getItem('xid.access_token')).toBeNull()
  })
  it('returns null when not signed in', async () => {
    const client = createXidTauriClient({ ...BASE_OPTIONS })

    expect(await client.getAccessToken()).toBeNull()
  })

  it('deletes a legacy refresh key while preserving a fresh authorization-code session', async () => {
    const keychain = createMemoryKeychainAdapter()
    const client = createXidTauriClient({
      ...BASE_OPTIONS,
      keychain,
      fetcher: makeTokenFetcher(),
    })
    await signInFully(client)
    await keychain.setItem('xid.refresh_token', 'rt.legacy')

    await expect(client.getAccessToken()).resolves.toBe(TOKEN)
    expect(await keychain.getItem('xid.refresh_token')).toBeNull()
  })

  it('clears an expired session without making a refresh request', async () => {
    const { fetcher, count } = trackFetches(makeTokenFetcher(TOKEN, 'rt.unexpected', 0))

    const keychain = createMemoryKeychainAdapter()
    const client = createXidTauriClient({
      ...BASE_OPTIONS,
      keychain,
      fetcher,
      now: () => 1_000_000,
    })

    await signInFully(client)

    const afterExchange = count()
    expect(await client.getAccessToken()).toBeNull()
    expect(count()).toBe(afterExchange)
    expect(await keychain.getItem('xid.access_token')).toBeNull()
    expect(await keychain.getItem('xid.refresh_token')).toBeNull()
    expect(await keychain.getItem('xid.session')).toBeNull()
  })
})

describe('createXidTauriClient.signOut', () => {
  it('clears local credentials without making a revocation request', async () => {
    const { fetcher, count } = trackFetches(makeTokenFetcher())
    const keychain = createMemoryKeychainAdapter()
    const client = createXidTauriClient({ ...BASE_OPTIONS, keychain, fetcher })

    await signInFully(client)
    await keychain.setItem('xid.refresh_token', 'rt.legacy')
    const afterExchange = count()
    await client.signOut()

    expect(await client.getAccessToken()).toBeNull()
    expect(await keychain.getItem('xid.refresh_token')).toBeNull()
    expect(count()).toBe(afterExchange)
  })

  it('returns null from getSession after sign-out', async () => {
    const keychain = createMemoryKeychainAdapter()
    const client = createXidTauriClient({ ...BASE_OPTIONS, keychain, fetcher: makeTokenFetcher() })

    await signInFully(client)
    await client.signOut()

    expect(await client.getSession()).toBeNull()
  })
})

describe('createXidTauriClient.buildSignOutUrl', () => {
  it('builds the OIDC end_session URL at the issuer', () => {
    const client = createXidTauriClient({ ...BASE_OPTIONS })

    const url = client.buildSignOutUrl()

    expect(url.origin).toBe('https://xid.dev')
    expect(url.pathname).toBe('/end_session')
  })

  it('includes id_token_hint when provided', () => {
    const client = createXidTauriClient({ ...BASE_OPTIONS })

    const url = client.buildSignOutUrl({ idTokenHint: 'id.jwt' })

    expect(url.searchParams.get('id_token_hint')).toBe('id.jwt')
  })

  it('includes post_logout_redirect_uri when provided', () => {
    const client = createXidTauriClient({ ...BASE_OPTIONS })

    const url = client.buildSignOutUrl({ postLogoutRedirectUri: 'myapp://logout' })

    expect(url.searchParams.get('post_logout_redirect_uri')).toBe('myapp://logout')
  })
})

describe('createXidTauriClient.setTokenStorage', () => {
  it('switches to the new adapter so tokens written to the old one are gone', async () => {
    const adapter1 = createMemoryKeychainAdapter()
    const client = createXidTauriClient({
      ...BASE_OPTIONS,
      keychain: adapter1,
      fetcher: makeTokenFetcher(),
    })

    await signInFully(client)

    const adapter2 = createMemoryKeychainAdapter()
    client.setTokenStorage(adapter2)

    expect(await client.getAccessToken()).toBeNull()
  })
})
