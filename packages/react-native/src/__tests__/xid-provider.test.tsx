import { act, renderHook, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { ReactNode } from 'react'

import type { BrowserInterface } from '../browser-interface'
import type { TokenCache } from '../token-cache'
import { saveTokenSet } from '../token-exchange'
import { useAuth, useSession, useUser } from '../native-auth'
import { XidProvider } from '../xid-provider'
import { useXidRnContext } from '../xid-rn-context'
import { makeMlDsaKey, mintToken } from '../../../core/src/__tests__/xid-jwt-fixture'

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

function makeWrapper(
  cache: TokenCache,
  fetcher?: typeof fetch,
): ({ children }: { children: ReactNode }) => ReactNode {
  const browser: BrowserInterface = { openAuthSession: async () => ({ type: 'cancel' }) }
  return ({ children }) => (
    <XidProvider
      tokenCache={cache}
      browser={browser}
      issuer="https://xid.dev"
      clientId="client_test"
      redirectUri="myapp://auth/callback"
      fetcher={fetcher}
    >
      {children}
    </XidProvider>
  )
}

describe('XidProvider cold start recovery', () => {
  it('restores persisted session after provider remount', async () => {
    const cache = makeCache()
    const key = await makeMlDsaKey('provider')
    const claims = {
      iss: 'https://xid.dev',
      sub: 'user_persisted',
      aud: 'client_test',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      sid: 'session_persisted',
      email: 'persisted@example.com',
    }
    await saveTokenSet(cache, {
      accessToken: 'at.persisted',
      idToken: await mintToken(key, claims, 'JWT'),
      expiresIn: 3600,
      claims,
    })
    const fetcher: typeof fetch = async (input) =>
      String(input).endsWith('/jwks')
        ? Response.json({ keys: [key.publicJwk] })
        : Response.json({ issuer: claims.iss, jwks_uri: `${claims.iss}/jwks` })
    const wrapper = makeWrapper(cache, fetcher)

    const first = renderHook(
      () => ({
        context: useXidRnContext(),
        auth: useAuth(),
        user: useUser(),
      }),
      { wrapper },
    )
    await waitFor(() => expect(first.result.current.context.isLoaded).toBe(true))
    expect(first.result.current.context.session?.accessToken).toBe('at.persisted')
    expect(first.result.current.auth).toMatchObject({
      isSignedIn: true,
      userId: 'user_persisted',
      sessionId: 'session_persisted',
    })
    expect(first.result.current.user).toMatchObject({
      isSignedIn: true,
      user: { id: 'user_persisted', email: 'persisted@example.com' },
    })
    first.unmount()

    const second = renderHook(() => ({ context: useXidRnContext(), auth: useAuth() }), { wrapper })
    await waitFor(() => expect(second.result.current.context.isLoaded).toBe(true))
    expect(second.result.current.context.session?.accessToken).toBe('at.persisted')
    expect(second.result.current.auth.isSignedIn).toBe(true)
  })

  it('does not expose an unverified token envelope as a signed-in session', async () => {
    const cache = makeCache()
    await saveTokenSet(cache, {
      accessToken: 'at.unverified',
      idToken: null,
      expiresIn: 3600,
    })

    const rendered = renderHook(
      () => ({
        auth: useAuth(),
        user: useUser(),
        session: useSession(),
      }),
      { wrapper: makeWrapper(cache) },
    )
    await waitFor(() => expect(rendered.result.current.auth.isLoaded).toBe(true))

    expect(rendered.result.current.auth.isSignedIn).toBe(false)
    expect(rendered.result.current.auth.session).toBeNull()
    await expect(rendered.result.current.auth.getToken()).resolves.toBeNull()
    expect(rendered.result.current.user.isSignedIn).toBe(false)
    expect(rendered.result.current.session.isSignedIn).toBe(false)
  })

  it('drops the in-memory session and releases no token while verification is unavailable', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      const cache = makeCache()
      const key = await makeMlDsaKey('provider-offline')
      const iat = Math.floor(Date.now() / 1000)
      const claims = {
        iss: 'https://xid.dev',
        sub: 'user_offline',
        aud: 'client_test',
        exp: iat + 7200,
        iat,
        sid: 'session_offline',
      }
      await saveTokenSet(cache, {
        accessToken: 'at.offline',
        idToken: await mintToken(key, claims, 'JWT'),
        expiresIn: 7200,
        claims,
      })
      const stored = new Map(cache.store)
      let online = true
      const fetcher: typeof fetch = async (input) => {
        if (!online) throw new TypeError('Network request failed')
        return String(input).endsWith('/jwks')
          ? Response.json({ keys: [key.publicJwk] })
          : Response.json({ issuer: claims.iss, jwks_uri: `${claims.iss}/jwks` })
      }
      const rendered = renderHook(() => ({ context: useXidRnContext(), auth: useAuth() }), {
        wrapper: makeWrapper(cache, fetcher),
      })
      await waitFor(() => expect(rendered.result.current.auth.isSignedIn).toBe(true))

      // Past the JWKS cache TTL, so the next restore needs the network.
      online = false
      vi.advanceTimersByTime(3_700_000)
      await act(async () => {
        await expect(rendered.result.current.auth.getToken()).rejects.toMatchObject({
          kind: 'unavailable',
        })
      })
      expect(rendered.result.current.context.session).toBeNull()
      expect(rendered.result.current.auth.isSignedIn).toBe(false)
      await expect(rendered.result.current.auth.getToken()).resolves.toBeNull()
      expect(cache.store).toEqual(stored)

      online = true
      vi.advanceTimersByTime(6_000)
      await act(async () => {
        await expect(rendered.result.current.context.restoreSession()).resolves.toMatchObject({
          accessToken: 'at.offline',
        })
      })
      expect(rendered.result.current.auth.isSignedIn).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })
})
