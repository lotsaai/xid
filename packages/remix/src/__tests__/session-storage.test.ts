// createXidSessionStorage and handleCallback against the installed @remix-run/node runtime with a
// test-only server-side store holding real ML-DSA-65 access tokens.
import { createCookieSessionStorage } from '@remix-run/node'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { handleCallback } from '../callback'
import { getAuth } from '../server'
import { createXidSessionStorage } from '../session'
import type { XidSessionData, XidSessionIdStorageStrategy } from '../types'
import { XID_SESSION_ACCESS_TOKEN_KEY, XID_SESSION_REFRESH_TOKEN_KEY } from '../types'
import { makeMlDsaKey, mintAccessToken } from './test-keys'

const SECRET = 'test-session-secret'
const REDIRECT_URI = 'https://app.example.com/auth/callback'

type TestRecord = { data: XidSessionData; expires: Date | undefined }

function makeTestStrategy(): XidSessionIdStorageStrategy & { records: Map<string, TestRecord> } {
  const records = new Map<string, TestRecord>()
  const live = (id: string): TestRecord | undefined => {
    const record = records.get(id)
    if (!record) return undefined
    if (record.expires && record.expires.getTime() <= Date.now()) {
      records.delete(id)
      return undefined
    }
    return record
  }
  return {
    records,
    async createData(data, expires) {
      const bytes = crypto.getRandomValues(new Uint8Array(32))
      const id = Buffer.from(bytes).toString('base64url')
      records.set(id, { data: { ...data }, expires })
      return id
    },
    async readData(id) {
      const record = live(id)
      return record ? { ...record.data } : null
    },
    async updateData(id, data, expires) {
      if (!live(id)) throw new Error('session record not found')
      records.set(id, { data: { ...data }, expires })
    },
    async deleteData(id) {
      records.delete(id)
    },
  }
}

function cookieHeader(setCookie: string): string {
  return setCookie.split(';')[0] as string
}

function stubTokenEndpoint(accessToken: string, refreshToken?: string | null): void {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: 3600,
          ...(refreshToken === null ? {} : { refresh_token: refreshToken ?? 'rt_opaque_refresh' }),
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    ),
  )
}

async function startSignIn(
  storage: ReturnType<typeof createXidSessionStorage>,
  cookie: string | null = null,
): Promise<string> {
  const session = await storage.getSession(cookie)
  session.set('xid:oauth_state', 'state_rt')
  session.set('xid:code_verifier', 'verifier_rt')
  session.set('xid:return_to', '/orders')
  session.set('app:theme', 'dark')
  return cookieHeader(await storage.commitSession(session))
}

function callbackRequest(prelogin: string): Request {
  return new Request(`${REDIRECT_URI}?code=code_rt&state=state_rt`, {
    headers: { cookie: prelogin },
  })
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Remix cookie session storage limit', () => {
  it('cannot commit a session holding an ML-DSA-65 access token', async () => {
    const key = await makeMlDsaKey('kid_cookie_limit')
    const token = await mintAccessToken(key)
    expect(token.length).toBeGreaterThan(4096)

    const cookieStorage = createCookieSessionStorage({
      cookie: { name: '__xid_session', secrets: [SECRET] },
    })
    const session = await cookieStorage.getSession(null)
    session.set(XID_SESSION_ACCESS_TOKEN_KEY, token)

    await expect(cookieStorage.commitSession(session)).rejects.toThrow(/exceed browser maximum/)
  })
})

describe('createXidSessionStorage with a server-side strategy', () => {
  it('signs in with an ML-DSA-65 token, reads, updates, logs out and rejects replay', async () => {
    const key = await makeMlDsaKey('kid_round_trip')
    const token = await mintAccessToken(key)
    expect(token.length).toBeGreaterThan(4096)
    stubTokenEndpoint(token)

    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const verify = {
      issuer: 'https://test.xid.dev',
      audience: 'client_test',
      jwtKey: key.publicJwk,
      sessionStorage: storage,
    }

    const prelogin = await startSignIn(storage)
    const preloginId = [...strategy.records.keys()][0] as string

    const result = await handleCallback(callbackRequest(prelogin), {
      clientId: 'client_test',
      redirectUri: REDIRECT_URI,
      sessionStorage: storage,
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.response.headers.get('location')).toBe('/orders')

    const setCookie = result.response.headers.get('set-cookie') as string
    expect(setCookie).toMatch(/^__xid_session=/)
    expect(setCookie).toMatch(/HttpOnly/)
    expect(setCookie).toMatch(/Secure/)
    expect(setCookie.length).toBeLessThan(400)
    expect(setCookie).not.toContain(token)

    // Sign-in rotated the session: the pre-login record is gone and one fresh record remains.
    expect(strategy.records.has(preloginId)).toBe(false)
    expect(strategy.records.size).toBe(1)
    const [authId, authRecord] = [...strategy.records.entries()][0] as [string, TestRecord]
    expect(authId).not.toBe(preloginId)
    expect(authRecord.data).toEqual({
      'app:theme': 'dark',
      [XID_SESSION_ACCESS_TOKEN_KEY]: token,
      [XID_SESSION_REFRESH_TOKEN_KEY]: 'rt_opaque_refresh',
    })

    const authCookie = cookieHeader(setCookie)
    const read = (cookie: string) =>
      getAuth(new Request('https://app.example.com/dashboard', { headers: { cookie } }), verify)
    expect((await read(authCookie)).userId).toBe('user_test')
    expect((await read(prelogin)).userId).toBeNull()

    // An ordinary update keeps the session identity.
    const session = await storage.getSession(authCookie)
    session.set('app:theme', 'light')
    expect(cookieHeader(await storage.commitSession(session))).toBe(authCookie)
    expect(strategy.records.get(authId)?.data['app:theme']).toBe('light')

    // Logout deletes the authenticated record and expires the cookie.
    const loggedOut = await storage.destroySession(await storage.getSession(authCookie))
    expect(loggedOut).toMatch(/Expires=Thu, 01 Jan 1970/)
    expect(strategy.records.size).toBe(0)

    // Replaying the old cookie is unauthenticated and cannot resurrect the record.
    expect((await read(authCookie)).userId).toBeNull()
    const replayed = await storage.getSession(authCookie)
    expect(replayed.data).toEqual({})
    replayed.set('app:theme', 'dark')
    const replayCookie = cookieHeader(await storage.commitSession(replayed))
    expect(replayCookie).not.toBe(authCookie)
    expect(strategy.records.has(authId)).toBe(false)
  })

  it('treats a signed but unknown session ID as a new session and never writes that ID', async () => {
    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const { createCookie } = await import('@remix-run/node')
    const forged = await createCookie('__xid_session', { secrets: [SECRET] }).serialize(
      'attacker_chosen_id',
    )

    const session = await storage.getSession(cookieHeader(forged))
    expect(session.data).toEqual({})
    session.set('app:theme', 'dark')
    await storage.commitSession(session)

    expect(strategy.records.has('attacker_chosen_id')).toBe(false)
    expect(strategy.records.size).toBe(1)
  })

  it('treats an expired record as unauthenticated', async () => {
    const key = await makeMlDsaKey('kid_expired_record')
    const token = await mintAccessToken(key)
    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })

    const session = await storage.getSession(null)
    session.set(XID_SESSION_ACCESS_TOKEN_KEY, token)
    const cookie = cookieHeader(await storage.commitSession(session))
    for (const record of strategy.records.values()) record.expires = new Date(Date.now() - 1000)

    const auth = await getAuth(
      new Request('https://app.example.com/dashboard', { headers: { cookie } }),
      {
        issuer: 'https://test.xid.dev',
        audience: 'client_test',
        jwtKey: key.publicJwk,
        sessionStorage: storage,
      },
    )
    expect(auth.userId).toBeNull()
    expect(strategy.records.size).toBe(0)
  })

  it('fails the callback without a cookie or stored token when persistence fails', async () => {
    const key = await makeMlDsaKey('kid_storage_failure')
    const token = await mintAccessToken(key)
    stubTokenEndpoint(token)

    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const prelogin = await startSignIn(storage)
    strategy.createData = async () => {
      throw new Error('session store unavailable')
    }

    const outcome = handleCallback(callbackRequest(prelogin), {
      clientId: 'client_test',
      redirectUri: REDIRECT_URI,
      sessionStorage: storage,
    })
    const error = await outcome.then(
      () => null,
      (cause: unknown) => cause as Error,
    )
    expect(error?.message).toBe('session store unavailable')
    expect(JSON.stringify(error)).not.toContain(token)
    for (const record of strategy.records.values()) {
      expect(Object.values(record.data)).not.toContain(token)
    }
  })

  it('rejects a session object it did not create', async () => {
    const storage = createXidSessionStorage({ secret: SECRET, strategy: makeTestStrategy() })
    const foreign = {
      get: () => undefined,
      set: () => {},
      unset: () => {},
      has: () => false,
      data: {},
    }
    await expect(storage.commitSession(foreign)).rejects.toThrow(TypeError)
  })

  it('re-login without a new refresh token drops the previous tokens and keeps app state', async () => {
    const key = await makeMlDsaKey('kid_relogin')
    const oldToken = await mintAccessToken(key)
    const newToken = await mintAccessToken(key)
    expect(newToken).not.toBe(oldToken)

    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const existing = await storage.getSession(null)
    existing.set(XID_SESSION_ACCESS_TOKEN_KEY, oldToken)
    existing.set(XID_SESSION_REFRESH_TOKEN_KEY, 'rt_previous')
    const oldCookie = cookieHeader(await storage.commitSession(existing))
    const oldId = [...strategy.records.keys()][0] as string

    const prelogin = await startSignIn(storage, oldCookie)
    expect(prelogin).toBe(oldCookie)
    stubTokenEndpoint(newToken, null)

    const result = await handleCallback(callbackRequest(prelogin), {
      clientId: 'client_test',
      redirectUri: REDIRECT_URI,
      sessionStorage: storage,
    })
    expect(result.ok).toBe(true)

    expect(strategy.records.has(oldId)).toBe(false)
    expect(strategy.records.size).toBe(1)
    const [, record] = [...strategy.records.entries()][0] as [string, TestRecord]
    expect(record.data).toEqual({
      'app:theme': 'dark',
      [XID_SESSION_ACCESS_TOKEN_KEY]: newToken,
    })
  })

  it('rejects a real session issued by another storage instance on commit and destroy', async () => {
    const strategyA = makeTestStrategy()
    const strategyB = makeTestStrategy()
    const storageA = createXidSessionStorage({ secret: SECRET, strategy: strategyA })
    const storageB = createXidSessionStorage({ secret: SECRET, strategy: strategyB })

    const fresh = await storageA.getSession(null)
    fresh.set('app:theme', 'dark')
    await expect(storageB.commitSession(fresh)).rejects.toThrow(TypeError)

    const cookie = cookieHeader(await storageA.commitSession(fresh))
    const stored = await storageA.getSession(cookie)
    const storedId = [...strategyA.records.keys()][0] as string
    await expect(storageB.commitSession(stored)).rejects.toThrow(TypeError)
    await expect(storageB.destroySession(stored)).rejects.toThrow(TypeError)

    expect(strategyB.records.size).toBe(0)
    expect(strategyA.records.has(storedId)).toBe(true)
    await storageA.destroySession(stored)
    expect(strategyA.records.size).toBe(0)
  })

  it('updates the stored record when a fresh session object is committed again', async () => {
    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const session = await storage.getSession(null)
    session.set('app:theme', 'dark')
    const first = cookieHeader(await storage.commitSession(session))

    session.set('app:theme', 'light')
    const second = cookieHeader(await storage.commitSession(session))

    expect(second).toBe(first)
    expect(strategy.records.size).toBe(1)
    expect([...strategy.records.values()][0]?.data).toEqual({ 'app:theme': 'light' })
  })

  it('deletes the stored record when a freshly committed session object is destroyed', async () => {
    const key = await makeMlDsaKey('kid_commit_destroy')
    const token = await mintAccessToken(key)
    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const session = await storage.getSession(null)
    session.set(XID_SESSION_ACCESS_TOKEN_KEY, token)
    const cookie = cookieHeader(await storage.commitSession(session))

    await storage.destroySession(session)

    expect(strategy.records.size).toBe(0)
    const auth = await getAuth(
      new Request('https://app.example.com/dashboard', { headers: { cookie } }),
      {
        issuer: 'https://test.xid.dev',
        audience: 'client_test',
        jwtKey: key.publicJwk,
        sessionStorage: storage,
      },
    )
    expect(auth.userId).toBeNull()
  })

  it('rejects an overlapping operation on the same session without orphaning a record', async () => {
    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const session = await storage.getSession(null)
    session.set('app:theme', 'dark')

    const outcomes = await Promise.allSettled([
      storage.commitSession(session),
      storage.commitSession(session),
      storage.destroySession(session),
    ])

    expect(outcomes.map((outcome) => outcome.status)).toEqual(['fulfilled', 'rejected', 'rejected'])
    expect(strategy.records.size).toBe(1)
    await storage.destroySession(session)
    expect(strategy.records.size).toBe(0)
  })

  it('rejects reuse of a destroyed session object', async () => {
    const strategy = makeTestStrategy()
    const storage = createXidSessionStorage({ secret: SECRET, strategy })
    const session = await storage.getSession(null)
    session.set('app:theme', 'dark')
    await storage.commitSession(session)
    await storage.destroySession(session)

    await expect(storage.commitSession(session)).rejects.toThrow(/destroyed/)
    await expect(storage.destroySession(session)).rejects.toThrow(/destroyed/)
    expect(strategy.records.size).toBe(0)
  })

  it.each([
    ['an empty secret array', []],
    ['an empty secret', ''],
    ['a whitespace secret', '   '],
    ['a blank secret among valid ones', [SECRET, ' ']],
  ])('rejects %s at construction', (_label, secret) => {
    expect(() =>
      createXidSessionStorage({
        secret: secret as string | string[],
        strategy: makeTestStrategy(),
      }),
    ).toThrow(/non-blank secret/)
  })

  it('rejects a missing strategy at construction', () => {
    expect(() =>
      createXidSessionStorage({ secret: SECRET } as Parameters<typeof createXidSessionStorage>[0]),
    ).toThrow(/server-side strategy/)
  })
})
