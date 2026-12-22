// Remix session: access_token / refresh_token live in the application's server-side strategy and the
// HttpOnly cookie carries only a signed session ID. Never use localStorage; keep the secret out of client bundles.

import { XID_SESSION_ACCESS_TOKEN_KEY, XID_SESSION_REFRESH_TOKEN_KEY } from './types'
import type {
  XidSession,
  XidSessionData,
  XidSessionIdStorageStrategy,
  XidSessionStorage,
  XidSessionStorageOptions,
} from './types'

// Minimal @remix-run/node surface used here (peer dep, supplied by the consumer at runtime).
type RemixCookieOptions = {
  secrets: readonly string[]
  maxAge?: number
  secure?: boolean
  path?: string
  domain?: string
  sameSite?: 'strict' | 'lax' | 'none'
  httpOnly?: boolean
}

type RemixCookie = {
  parse: (cookieHeader: string | null) => Promise<unknown>
}

type RemixSession = XidSession & { readonly id: string }

type RemixSessionStorage = {
  commitSession: (session: RemixSession) => Promise<string>
  destroySession: (session: RemixSession) => Promise<string>
}

type RemixNodeModule = {
  createCookie: (name: string, options: RemixCookieOptions) => RemixCookie
  createSession: (data: XidSessionData, id: string) => RemixSession
  isSession: (value: unknown) => value is RemixSession
  createSessionStorage: (
    options: XidSessionIdStorageStrategy & { cookie: RemixCookie },
  ) => RemixSessionStorage
}

// 延迟 import，避免 library bundle 硬依赖 @remix-run/node。
async function getRemixNode(): Promise<RemixNodeModule> {
  const mod = (await import('@remix-run/node')) as unknown as RemixNodeModule
  return mod
}

// 首次 getSession/commit/destroy 时才动态 import Remix（peerDep 运行时满足）。
export function createXidSessionStorage(options: XidSessionStorageOptions): XidSessionStorage {
  const secrets = Array.isArray(options.secret) ? options.secret : [options.secret as string]
  // Remix serializes the cookie unsigned when there are no secrets, so fail before any request.
  if (
    secrets.length === 0 ||
    secrets.some((value) => typeof value !== 'string' || value.trim() === '')
  ) {
    throw new TypeError('createXidSessionStorage requires at least one non-blank secret')
  }
  const { strategy } = options
  if (!strategy) {
    throw new TypeError('createXidSessionStorage requires a server-side strategy')
  }
  // Remix's isSession is structural; only sessions issued by this instance may be committed here.
  const issued = new WeakSet<object>()
  // Remix never sets the ID on a fresh session object; remember the record its first commit created.
  const persistedIds = new WeakMap<object, string>()
  const busy = new WeakSet<object>()
  const destroyed = new WeakSet<object>()

  let runtime: {
    remix: RemixNodeModule
    cookie: RemixCookie
    storage: RemixSessionStorage
  } | null = null

  async function ensureRuntime() {
    if (runtime) return runtime
    const remix = await getRemixNode()
    const cookie = remix.createCookie(options.cookieName ?? '__xid_session', {
      secrets,
      maxAge: options.maxAge ?? 2592000,
      secure: options.secure ?? true,
      path: options.path ?? '/',
      sameSite: options.sameSite ?? 'lax',
      httpOnly: true,
      ...(options.domain ? { domain: options.domain } : {}),
    })
    const storage = remix.createSessionStorage({
      cookie,
      createData: (data, expires) => strategy.createData(data, expires),
      readData: (id) => strategy.readData(id),
      updateData: (id, data, expires) => strategy.updateData(id, data, expires),
      // A session that was never stored has no record to delete.
      deleteData: async (id) => {
        if (id) await strategy.deleteData(id)
      },
    })
    runtime = { remix, cookie, storage }
    return runtime
  }

  // Runs one commit or destroy at a time per session object, against the record it currently owns.
  async function withSession(
    session: XidSession,
    operation: (current: RemixSession, rt: NonNullable<typeof runtime>) => Promise<string>,
  ): Promise<string> {
    const rt = await ensureRuntime()
    if (!rt.remix.isSession(session) || !issued.has(session)) {
      throw new TypeError('Session was not created by this session storage')
    }
    if (destroyed.has(session)) throw new Error('Session has been destroyed')
    // Checked and claimed synchronously so overlapping calls cannot both create a record.
    if (busy.has(session)) throw new Error('Session has another operation in progress')
    busy.add(session)
    try {
      const id = persistedIds.get(session) ?? session.id
      return await operation(rt.remix.createSession(session.data, id), rt)
    } finally {
      busy.delete(session)
    }
  }

  return {
    async getSession(cookieHeader) {
      const { remix, cookie } = await ensureRuntime()
      const parsed = cookieHeader ? await cookie.parse(cookieHeader) : null
      const id = typeof parsed === 'string' ? parsed : ''
      const data = id ? await strategy.readData(id) : null
      // Remix keeps the cookie's ID when no record exists; drop it so a commit never writes a
      // missing, expired or attacker-chosen ID and always creates a fresh record instead.
      const session = data ? remix.createSession(data, id) : remix.createSession({}, '')
      issued.add(session)
      return session
    },

    commitSession(session) {
      return withSession(session, async (current, { cookie, storage }) => {
        const setCookie = await storage.commitSession(current)
        if (!current.id) {
          const id = await cookie.parse(setCookie.split(';')[0] as string)
          if (typeof id !== 'string' || !id) throw new Error('Committed session has no ID')
          persistedIds.set(session, id)
        }
        return setCookie
      })
    },

    destroySession(session) {
      return withSession(session, async (current, { storage }) => {
        const setCookie = await storage.destroySession(current)
        destroyed.add(session)
        return setCookie
      })
    },
  }
}

export function getTokenFromSession(session: XidSession): string | undefined {
  return session.get(XID_SESSION_ACCESS_TOKEN_KEY)
}

export function getRefreshTokenFromSession(session: XidSession): string | undefined {
  return session.get(XID_SESSION_REFRESH_TOKEN_KEY)
}

export function setTokensInSession(
  session: XidSession,
  tokens: { accessToken: string; refreshToken?: string },
): void {
  session.set(XID_SESSION_ACCESS_TOKEN_KEY, tokens.accessToken)
  if (tokens.refreshToken) {
    session.set(XID_SESSION_REFRESH_TOKEN_KEY, tokens.refreshToken)
  }
}

export function clearTokensFromSession(session: XidSession): void {
  session.unset(XID_SESSION_ACCESS_TOKEN_KEY)
  session.unset(XID_SESSION_REFRESH_TOKEN_KEY)
}
