// magic-link 单元测试:jti 哈希入库(非 token 明文)、TTL 内并行有效、scanner-safe GET、
// 显式 POST 消费、continue 路径净化与防重放。

import { Hono } from 'hono'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { sha256Hex } from '@xid-kit/crypto'
import { createTenantDb } from '@xid-kit/db'
import type { TenantVar, XidHonoEnv } from '../../lib/types'
import { handleMagicLinkVerify, handleMagicLinkVerifyRedirect, sendMagicLink } from '../magic-link'
import { execCtx, makeEnv, makeTenant, testErrorHandler } from '../../me-auth/__tests__/helpers'
import { resolveTokenTenant } from '../../me-auth/token-tenant'
import { signPqJwt } from '../../oidc/shared'
import { verifyMlDsaLinkJwt } from '../../oauth/lib/pq-access-token-verify'
import {
  attachPasswordlessEmail,
  createPasswordlessEmailUser,
  markPrimaryEmailVerified,
} from '../../me-auth/passwordless-users'
import { convertGuestUserById, loadGuestConversionContext } from '../../me-auth/guest-conversion'
import { issueSession } from '../../lib/session'
import { AppError } from '../../lib/errors'
import {
  buildTestTenant,
  CLASSICAL_TEST_KID,
  signClassicalTestJwt,
  signPqTestJwt,
} from '../../oidc/__tests__/helpers'

const LOGIN_FLOW_CONTEXT = JSON.stringify({
  version: 1,
  intent: null,
  continuePath: '/console',
  applicationClientId: null,
  invitationId: null,
})

vi.mock('@xid-kit/db', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xid-kit/db')>()
  return { ...actual, createTenantDb: vi.fn() }
})

vi.mock('../../oidc/shared', () => ({
  signPqJwt: vi.fn().mockResolvedValue({ token: 'header.payload.signature', kid: 'pq_k1' }),
}))

vi.mock('../../oauth/lib/pq-access-token-verify', () => ({
  LINK_TOKEN_TYP: 'xid-link+jwt',
  verifyMlDsaLinkJwt: vi.fn(),
}))

type SignCall = { typ: string; payload: Record<string, string> }
function signCall(index = 0): SignCall {
  return vi.mocked(signPqJwt).mock.calls[index]?.[2] as SignCall
}

vi.mock('../../me-auth/guest-conversion', () => ({
  loadGuestConversionContext: vi.fn().mockResolvedValue(null),
  convertGuestUserById: vi.fn().mockResolvedValue(false),
}))

vi.mock('../../me-auth/passwordless-users', () => ({
  attachPasswordlessEmail: vi.fn().mockResolvedValue(undefined),
  createPasswordlessEmailUser: vi.fn().mockResolvedValue('user-new'),
  markPrimaryEmailVerified: vi.fn().mockResolvedValue(undefined),
  shouldSkipDefaultMembership: vi.fn().mockReturnValue(false),
}))

vi.mock('../../me-auth/token-tenant', () => ({
  resolveTokenTenant: vi.fn(),
}))

vi.mock('../../lib/mfa-session', () => ({
  resolvePostAuthMfaGate: vi.fn().mockResolvedValue({}),
}))

vi.mock('../../lib/session', () => ({
  issueSession: vi.fn().mockResolvedValue({
    session: { sessionId: 'sess-1' },
    setCookie: () => {},
  }),
}))

vi.mock('../../lib/verify-rate-limit', () => ({
  enforceVerifyRateLimit: vi.fn().mockResolvedValue(undefined),
}))

function magicLinkDb(overrides: Record<string, unknown> = {}) {
  const hardDelete = vi.fn().mockResolvedValue(undefined)
  const insert = vi.fn().mockResolvedValue(undefined)
  return {
    userEmails: {
      findOne: vi.fn().mockResolvedValue({ userId: 'user-existing' }),
      update: vi.fn().mockResolvedValue([]),
    },
    verificationTokens: { hardDelete, insert, findOne: vi.fn(), update: vi.fn() },
    magicLinkTokens: { hardDelete, insert, findOne: vi.fn(), update: vi.fn() },
    users: {
      findOne: vi.fn().mockResolvedValue({
        id: 'user-existing',
        primaryEmailId: null,
        status: 'active',
        deletedAt: null,
        lockoutUntil: null,
      }),
    },
    sessions: { update: vi.fn().mockResolvedValue([]) },
    organizations: { findOne: vi.fn() },
    memberships: { findMany: vi.fn().mockResolvedValue([]) },
    ...overrides,
  } as unknown as ReturnType<typeof createTenantDb>
}

function sendContext(tenant: TenantVar): Hono<XidHonoEnv> {
  const app = new Hono<XidHonoEnv>()
  app.onError(testErrorHandler)
  app.use('*', async (c, next) => {
    c.set('tenant', tenant)
    await next()
  })
  app.post('/send', async (c) => {
    await sendMagicLink(c, 'user@example.com')
    return c.json({ ok: true })
  })
  return app
}

async function postSend(app: Hono<XidHonoEnv>, env: Env): Promise<Response> {
  return app.request('https://tenant-1.xid.dev/send', { method: 'POST' }, env, execCtx)
}

describe('sendMagicLink', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(createTenantDb).mockReturnValue(magicLinkDb())
  })

  it('without an active ML-DSA-65 key returns 503 and stores, audits and queues nothing', async () => {
    vi.mocked(signPqJwt).mockRejectedValueOnce(new AppError('temporarily_unavailable'))
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    const env = makeEnv({ emailSend })
    env.AUDIT_QUEUE = { send: auditSend } as unknown as Queue
    const res = await postSend(sendContext(makeTenant() as unknown as TenantVar), env)
    expect(res.status).toBe(503)
    const db = vi.mocked(createTenantDb).mock.results[0]?.value as ReturnType<typeof magicLinkDb>
    expect(db.magicLinkTokens.insert).not.toHaveBeenCalled()
    expect(db.magicLinkTokens.hardDelete).not.toHaveBeenCalled()
    expect(auditSend).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()
  })

  it('stores jti SHA-256 hash and queues email for existing user login', async () => {
    const emailSend = vi.fn()
    const env = makeEnv({ emailSend })
    const tenant = makeTenant() as unknown as TenantVar
    const app = sendContext(tenant)

    const res = await postSend(app, env)
    expect(res.status).toBe(200)
    expect(signPqJwt).toHaveBeenCalledWith(tenant, env.KEK, expect.anything())
    expect(signCall().typ).toBe('xid-link+jwt')
    const jti = signCall().payload.jti
    expect(jti).toBeTruthy()

    const db = vi.mocked(createTenantDb).mock.results[0]?.value as ReturnType<typeof magicLinkDb>
    expect(db.magicLinkTokens.insert).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-existing',
        tokenHash: await sha256Hex(jti),
      }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link',
        recipient: 'user@example.com',
        payload: expect.objectContaining({
          token: 'header.payload.signature',
          link: expect.stringContaining('/magic-link#token='),
        }),
      }),
    )
    const queued = emailSend.mock.calls[0]?.[0] as { payload: { link: string } }
    expect(queued.payload.link).toContain('#token=header.payload.signature')
  })

  it('uses one combined rate-limit reservation for magic-link delivery', async () => {
    const requests: Request[] = []
    const env = makeEnv({ emailSend: vi.fn() })
    env.RATE_LIMITER = {
      idFromName: vi.fn(() => ({ toString: () => 'rl-id' }) as DurableObjectId),
      get: vi.fn(() => ({
        fetch: async (input: RequestInfo, init?: RequestInit) => {
          const request = typeof input === 'string' ? new Request(input, init) : input
          requests.push(request)
          return new Response(JSON.stringify({ allowed: true, retryAfter: 0, counts: [1, 1] }))
        },
      })),
    } as unknown as DurableObjectNamespace
    const app = sendContext(makeTenant() as unknown as TenantVar)

    const res = await postSend(app, env)

    expect(res.status).toBe(200)
    expect(requests).toHaveLength(1)
    expect(new URL(requests[0]?.url ?? '').pathname).toBe('/reserve')
    await expect(requests[0]?.json()).resolves.toMatchObject({
      windows: [
        { key: 'ml:min:tenant-1:user@example.com' },
        { key: 'ml:hour:tenant-1:user@example.com' },
      ],
    })
  })

  it('concurrent resend preserves both independently valid magic-link credentials', async () => {
    const activeTokenHashes = new Set<string>()
    const hardDelete = vi.fn(async () => undefined)
    const insert = vi.fn(async (values: { tokenHash: string }) => {
      activeTokenHashes.add(values.tokenHash)
      return { id: values.tokenHash }
    })
    vi.mocked(createTenantDb).mockReturnValue(
      magicLinkDb({ magicLinkTokens: { hardDelete, insert, findOne: vi.fn(), update: vi.fn() } }),
    )
    const emailSend = vi.fn()
    const env = makeEnv({ emailSend })
    const app = sendContext(makeTenant() as unknown as TenantVar)

    const responses = await Promise.all([postSend(app, env), postSend(app, env)])

    expect(responses.map((response) => response.status)).toEqual([200, 200])
    expect(activeTokenHashes.size).toBe(2)
    expect(emailSend).toHaveBeenCalledTimes(2)
  })

  it('enumeration-safe: disabled magic link returns without queueing email', async () => {
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    const env = makeEnv({ emailSend, auditSend })
    const tenant = makeTenant() as unknown as TenantVar
    tenant.policy.hostedAuth.magicLink = {
      enabled: false,
      allowLogin: true,
      allowUserCreation: true,
    }
    const app = sendContext(tenant)

    const res = await postSend(app, env)
    expect(res.status).toBe(200)
    expect(emailSend).not.toHaveBeenCalled()
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.policy_denied',
        payload: expect.objectContaining({ method: 'magicLink', reason: 'method_disabled' }),
      }),
    )
  })

  it('creates passwordless user when email is unknown and user_creation allowed', async () => {
    vi.mocked(createTenantDb).mockReturnValue(
      magicLinkDb({
        userEmails: { findOne: vi.fn().mockResolvedValue(null) },
      }),
    )
    const tenant = makeTenant() as unknown as TenantVar
    tenant.policy.hostedAuth.magicLink = {
      enabled: true,
      allowLogin: true,
      allowUserCreation: true,
    }
    const emailSend = vi.fn()
    const env = makeEnv({ emailSend })
    const app = sendContext(tenant)

    await postSend(app, env)
    expect(createPasswordlessEmailUser).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'user@example.com', tenantId: 'tenant-1' }),
    )
    expect(emailSend).toHaveBeenCalled()
  })

  it('closed creation (Lotsa bootstrap shape): unknown email gets 200 with no user or mail; existing user still gets a link', async () => {
    const tenant = makeTenant() as unknown as TenantVar
    tenant.policy.hostedAuth.allowUserCreation = false
    tenant.policy.hostedAuth.magicLink = {
      enabled: true,
      allowLogin: true,
      allowUserCreation: false,
    }
    const unknownDb = magicLinkDb({ userEmails: { findOne: vi.fn().mockResolvedValue(null) } })
    vi.mocked(createTenantDb).mockReturnValueOnce(unknownDb)
    const emailSend = vi.fn()
    const env = makeEnv({ emailSend })

    const unknown = await postSend(sendContext(tenant), env)
    expect(unknown.status).toBe(200)
    expect(createPasswordlessEmailUser).not.toHaveBeenCalled()
    expect(loadGuestConversionContext).not.toHaveBeenCalled()
    expect(unknownDb.magicLinkTokens.insert).not.toHaveBeenCalled()
    expect(signPqJwt).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()

    const existing = await postSend(sendContext(tenant), env)
    expect(existing.status).toBe(200)
    expect(createPasswordlessEmailUser).not.toHaveBeenCalled()
    expect(emailSend).toHaveBeenCalledOnce()
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'magic_link', recipient: 'user@example.com' }),
    )
  })

  it('持有效 guest session 时不建号,email 挂到当前 guest user', async () => {
    vi.mocked(createTenantDb).mockReturnValue(
      magicLinkDb({ userEmails: { findOne: vi.fn().mockResolvedValue(null) } }),
    )
    vi.mocked(loadGuestConversionContext).mockResolvedValueOnce({
      session: {} as never,
      userId: 'guest-1',
    })
    const tenant = makeTenant() as unknown as TenantVar
    tenant.policy.hostedAuth.magicLink = {
      enabled: true,
      allowLogin: true,
      allowUserCreation: true,
    }
    const emailSend = vi.fn()

    await postSend(sendContext(tenant), makeEnv({ emailSend }))

    expect(createPasswordlessEmailUser).not.toHaveBeenCalled()
    expect(attachPasswordlessEmail).toHaveBeenCalledWith(
      expect.objectContaining({ userId: 'guest-1', email: 'user@example.com' }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ userId: 'guest-1' }) }),
    )
  })

  function sendWithFlowContext(
    tenant: TenantVar,
    options: { applicationClientId?: string; continuePath?: string },
  ): Hono<XidHonoEnv> {
    const app = new Hono<XidHonoEnv>()
    app.onError(testErrorHandler)
    app.use('*', async (c, next) => {
      c.set('tenant', tenant)
      await next()
    })
    app.post('/send', async (c) => {
      await sendMagicLink(c, 'user@example.com', options)
      return c.json({ ok: true })
    })
    return app
  }

  it('signs the /authorize continuation into the flow for an application sign-in', async () => {
    const emailSend = vi.fn()
    const app = sendWithFlowContext(makeTenant() as unknown as TenantVar, {
      applicationClientId: 'app-1',
      continuePath: '/authorize?authz_request_id=authz-1&client_id=app-1',
    })

    const res = await postSend(app, makeEnv({ emailSend }))

    expect(res.status).toBe(200)
    expect(JSON.parse(signCall().payload.flow_context ?? '')).toMatchObject({
      continuePath: '/authorize?authz_request_id=authz-1&client_id=app-1',
      applicationClientId: 'app-1',
    })
    expect(emailSend).toHaveBeenCalledOnce()
  })

  it('rejects an application sign-in without a continuation before reserving send quota', async () => {
    const emailSend = vi.fn()
    const env = makeEnv({ emailSend })
    const rateLimiterGet = vi.fn()
    env.RATE_LIMITER = {
      idFromName: vi.fn(() => ({ toString: () => 'rl-id' }) as DurableObjectId),
      get: rateLimiterGet,
    } as unknown as DurableObjectNamespace
    const app = sendWithFlowContext(makeTenant() as unknown as TenantVar, {
      applicationClientId: 'app-1',
    })

    const res = await postSend(app, env)

    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ code: 'invalid_request' })
    expect(rateLimiterGet).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()
  })
})

describe('handleMagicLinkVerify', () => {
  const verifyJti = 'jti-verify-1'

  beforeEach(async () => {
    vi.clearAllMocks()
    const tokenHash = await sha256Hex(verifyJti)
    vi.mocked(resolveTokenTenant).mockImplementation(
      async (_c, _token) => makeTenant() as TenantVar,
    )
    vi.mocked(createTenantDb).mockReturnValue(
      magicLinkDb({
        magicLinkTokens: {
          findOne: vi.fn().mockResolvedValue({
            tokenHash,
            userId: 'user-1',
            flowContext: LOGIN_FLOW_CONTEXT,
            consumedAt: null,
            expiresAt: new Date(Date.now() + 600_000),
          }),
          update: vi.fn().mockResolvedValue([]),
          hardDelete: vi.fn(),
          insert: vi.fn(),
        },
        memberships: {
          findMany: vi
            .fn()
            .mockResolvedValue([{ orgId: 'tenant-1', userId: 'user-1', status: 'active' }]),
        },
      }),
    )
    vi.mocked(verifyMlDsaLinkJwt).mockResolvedValue({
      ok: true,
      payload: {
        sub: 'user-1',
        jti: verifyJti,
        purpose: 'magic_link',
        action: 'login',
        flow_context: LOGIN_FLOW_CONTEXT,
      },
    } as never)
  })

  function verifyApp(tenant: TenantVar): Hono<XidHonoEnv> {
    const app = new Hono<XidHonoEnv>()
    app.onError(testErrorHandler)
    app.use('*', async (c, next) => {
      c.set('tenant', tenant)
      await next()
    })
    app.get('/auth/magic-link/verify', handleMagicLinkVerifyRedirect)
    app.post('/auth/magic-link/verify', handleMagicLinkVerify)
    return app
  }

  function postVerify(app: Hono<XidHonoEnv>, env: Env, query = ''): Promise<Response> {
    return app.request(
      `https://tenant-1.xid.dev/auth/magic-link/verify${query}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: 'valid.jwt.sig' }),
      },
      env,
      execCtx,
    )
  }

  it('accepts a genuine ML-DSA-65 link and rejects a genuine ES256 one without consuming it', async () => {
    const real = await vi.importActual<typeof import('../../oauth/lib/pq-access-token-verify')>(
      '../../oauth/lib/pq-access-token-verify',
    )
    vi.mocked(verifyMlDsaLinkJwt).mockImplementation(real.verifyMlDsaLinkJwt)
    const { ctx, kekB64 } = await buildTestTenant()
    const tenant = {
      ...makeTenant('tenant-1', 'https://tenant-1.xid.dev'),
      pqSigningKeys: ctx.pqSigningKeys,
    } as unknown as TenantVar
    vi.mocked(resolveTokenTenant).mockResolvedValue(tenant)
    const now = Math.floor(Date.now() / 1000)
    const claims = {
      iss: tenant.issuer,
      tenant_id: tenant.tenantId,
      sub: 'user-1',
      jti: verifyJti,
      iat: now,
      exp: now + 900,
      purpose: 'magic_link',
      action: 'login',
      flow_context: LOGIN_FLOW_CONTEXT,
    }
    const app = verifyApp(tenant)
    const verify = (token: string) =>
      app.request(
        'https://tenant-1.xid.dev/auth/magic-link/verify',
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ token }),
        },
        makeEnv(),
        execCtx,
      )

    for (const kid of [CLASSICAL_TEST_KID, ctx.pqSigningKeys?.[0]?.kid]) {
      const classical = await signClassicalTestJwt(claims, {
        kid,
        typ: 'xid-link+jwt',
      })
      const rejected = await verify(classical)
      expect(((await rejected.json()) as { code: string }).code).toBe('magic_link_invalid')
    }
    // Rejected before any ledger read or consumption.
    expect(createTenantDb).not.toHaveBeenCalled()
    expect(issueSession).not.toHaveBeenCalled()

    const genuine = await signPqTestJwt(tenant, kekB64, claims, 'xid-link+jwt')
    const accepted = await verify(genuine)
    expect(accepted.status).toBe(200)
    expect(issueSession).toHaveBeenCalledOnce()
  })

  it('legacy GET redirects to a fragment confirmation without consuming the token', async () => {
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar
    const app = verifyApp(tenant)

    const res = await app.request(
      'https://tenant-1.xid.dev/auth/magic-link/verify?token=valid.jwt.sig',
      {},
      makeEnv(),
      execCtx,
    )

    expect(res.status).toBe(303)
    expect(res.headers.get('Location')).toBe(
      'https://tenant-1.xid.dev/magic-link#token=valid.jwt.sig',
    )
    expect(createTenantDb).not.toHaveBeenCalled()
  })

  it('rejects replay when verification token already consumed', async () => {
    const tokenHash = await sha256Hex(verifyJti)
    vi.mocked(createTenantDb).mockReturnValue(
      magicLinkDb({
        magicLinkTokens: {
          findOne: vi.fn().mockResolvedValue({
            tokenHash,
            userId: 'user-1',
            flowContext: LOGIN_FLOW_CONTEXT,
            consumedAt: new Date(),
            expiresAt: new Date(Date.now() + 600_000),
          }),
          update: vi.fn(),
          hardDelete: vi.fn(),
          insert: vi.fn(),
        },
      }),
    )
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar
    const app = verifyApp(tenant)
    const res = await postVerify(app, makeEnv())
    expect(res.status).toBe(400)
    expect(((await res.json()) as { code: string }).code).toBe('magic_link_invalid')
  })

  it('ignores a rewritten continue query and follows the signed server flow', async () => {
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar
    const app = verifyApp(tenant)
    const res = await postVerify(app, makeEnv(), '?continue=//evil.test/phish')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ redirectUrl: '/console' })
  })

  it('账户不可用 -> account_locked,不消费链接、不标记邮箱已验证、不签发 session', async () => {
    const suspendedDb = magicLinkDb({
      users: {
        findOne: vi.fn().mockResolvedValue({ id: 'user-1', status: 'suspended', deletedAt: null }),
      },
    })
    vi.mocked(createTenantDb).mockReturnValue(suspendedDb)
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar
    const res = await postVerify(verifyApp(tenant), makeEnv())

    expect(res.status).toBe(403)
    expect(((await res.json()) as { code: string }).code).toBe('account_locked')
    expect(suspendedDb.magicLinkTokens.update).not.toHaveBeenCalled()
    expect(markPrimaryEmailVerified).not.toHaveBeenCalled()
    expect(issueSession).not.toHaveBeenCalled()
  })

  it('token 绑定的是 guest user -> 验证成功后按 userId 转正', async () => {
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar
    const res = await postVerify(verifyApp(tenant), makeEnv())

    expect(res.status).toBe(200)
    expect(convertGuestUserById).toHaveBeenCalledWith(
      expect.objectContaining({ userId: 'user-1', provisionedBy: 'hosted_passwordless' }),
    )
  })

  it('浏览器持另一个 guest session -> invalid_credentials,不消费链接、不签发 session', async () => {
    const db = magicLinkDb()
    vi.mocked(createTenantDb).mockReturnValue(db)
    vi.mocked(loadGuestConversionContext).mockResolvedValueOnce({
      userId: 'guest-1',
    } as never)
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar

    const res = await postVerify(verifyApp(tenant), makeEnv())

    expect(res.status).toBe(401)
    expect(((await res.json()) as { code: string }).code).toBe('invalid_credentials')
    expect(db.magicLinkTokens.update).not.toHaveBeenCalled()
    expect(issueSession).not.toHaveBeenCalled()
  })

  it('rejects JWT with non-magic_link purpose', async () => {
    vi.mocked(verifyMlDsaLinkJwt).mockResolvedValue({
      ok: true,
      payload: { sub: 'user-1', jti: 'jti-1', purpose: 'email_verify', action: 'login' },
    } as never)
    const tenant = makeTenant('tenant-1', 'https://tenant-1.xid.dev') as unknown as TenantVar
    const app = verifyApp(tenant)
    const res = await postVerify(app, makeEnv())
    expect(((await res.json()) as { code: string }).code).toBe('magic_link_invalid')
  })
})
