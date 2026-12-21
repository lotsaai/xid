// POST /auth/forgot-password + /auth/reset-password 单测:
// forgot:email 不存在 -> 200(枚举防护)/ 限流 -> rate_limited(429)/ email 存在 -> 200 + 发邮件。
// reset:token 过期 -> token_expired / token 无效 -> token_invalid / HIBP -> password_breached /
//   happy -> 200 + 签发 session / 跨租户 token 消费按 userId 校验。

import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('@xid-kit/i18n', () => ({ renderScopeDescription: (s: string) => s }))

vi.mock('@xid-kit/crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xid-kit/crypto')>()
  return { ...actual, sha256Hex: vi.fn().mockResolvedValue('hash-of-token') }
})

vi.mock('@xid-kit/db', () => ({
  createTenantDb: vi.fn(),
  resolveInstanceLogin: vi.fn(),
  resolveTenantContextById: vi.fn(),
  resolveTenantContextByIssuer: vi.fn(),
  schema: {
    userEmails: { email: 'email', userId: 'userId' },
    users: { id: 'id', status: 'status', deletedAt: 'deletedAt' },
    passwordResetTokens: { userId: 'userId', purpose: 'purpose', tokenHash: 'tokenHash' },
    passwords: { userId: 'userId' },
    passwordHistory: { userId: 'userId' },
    sessions: { id: 'id' },
    memberships: { userId: 'userId', status: 'status', orgId: 'orgId' },
    organizations: { id: 'id', status: 'status', deletedAt: 'deletedAt' },
  },
}))

vi.mock('../../lib/mfa-session', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/mfa-session')>()
  return { ...actual, resolvePostAuthMfaGate: vi.fn().mockResolvedValue({}) }
})

vi.mock('../../auth/password', () => ({
  createResetToken: vi.fn().mockResolvedValue({
    token: 'reset.token.sig',
    tokenHash: 'hash-of-token',
    expiresAt: new Date(Date.now() + 900000),
    jti: 'jti-1',
  }),
  verifyResetToken: vi.fn(),
  validatePasswordLength: vi.fn().mockReturnValue({ ok: true, value: true }),
  checkHibpBreached: vi.fn().mockResolvedValue(false),
  isPasswordReused: vi.fn().mockResolvedValue(false),
  passwordReuseTag: vi.fn().mockResolvedValue('pwd-reuse:v1:test'),
  hashPassword: vi
    .fn()
    .mockResolvedValue({ hash: '$argon2id$h', algo: 'argon2id', pepperVersion: 1 }),
}))

vi.mock('../../oidc/shared', () => ({
  loadPqSigner: vi.fn().mockResolvedValue({ kid: 'pq_k1', privateKey: {} }),
}))

import {
  createTenantDb,
  resolveInstanceLogin,
  resolveTenantContextById,
  resolveTenantContextByIssuer,
} from '@xid-kit/db'
import {
  checkHibpBreached,
  createResetToken,
  isPasswordReused,
  validatePasswordLength,
  verifyResetToken,
} from '../../auth/password'
import { loadPqSigner } from '../../oidc/shared'
import { registerSessionAuthRoutes } from '../index'
import { execCtx, makeApp, makeEnv, makeTenant } from './helpers'

function post(app: ReturnType<typeof makeApp>, env: Env, path: string, body: unknown) {
  return app.request(
    path,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
    env,
    execCtx,
  )
}

function unsignedResetTokenPayload(payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `header.${body}.signature`
}

function validReset(
  context: Partial<{
    intent: string | null
    continuePath: string | null
    clientId: string | null
    emailHash: string | null
    emailId: string | null
  }> = {},
) {
  return {
    ok: true as const,
    userId: 'user-1',
    jti: 'jti-1',
    context: {
      intent: null,
      continuePath: null,
      clientId: null,
      emailHash: 'hash-of-token',
      emailId: 'email-1',
      ...context,
    },
  }
}

// Redemption runs as one D1 batch (consume + password write + old-credential revocation): records
// SQL and simulates D1 changes per statement. consumed=false simulates losing a concurrent
// redemption (consume changes 0 rows); hadPassword=false simulates a history copy of 0 rows (first
// password).
function makeRecordingDb(options: { consumed?: boolean; hadPassword?: boolean } = {}) {
  const { consumed = true, hadPassword = true } = options
  const statements: { sql: string; binds: unknown[] }[] = []
  const changesFor = (sql: string): number => {
    if (sql.includes('SET consumed_at')) return consumed ? 1 : 0
    if (sql.includes('INSERT INTO password_history')) return consumed && hadPassword ? 1 : 0
    return consumed ? 1 : 0
  }
  const batch = vi.fn(async (batched: { sql: string }[]) =>
    batched.map((statement) => ({ meta: { changes: changesFor(statement.sql) } })),
  )
  const db = {
    prepare: (sql: string) => ({
      bind: (...binds: unknown[]) => {
        statements.push({ sql, binds })
        return { sql, binds }
      },
    }),
    batch,
  } as unknown as D1Database
  return { db, statements, batch }
}

// Issuance persists the token row with one conditional INSERT on env.DB: records its binds and
// reports one inserted row, as when the recipient is still eligible.
function issuingEnv(options: Parameters<typeof makeEnv>[0] = {}, inserts: unknown[][] = []): Env {
  const DB = {
    prepare: (sql: string) => ({
      bind: (...binds: unknown[]) => ({
        run: async () => {
          if (sql.includes('INSERT INTO password_reset_tokens')) inserts.push(binds)
          return { meta: { changes: 1 } }
        },
      }),
    }),
  } as unknown as D1Database
  return { ...makeEnv(options), DB } as Env
}

function resetEnv(
  options: Parameters<typeof makeEnv>[0] = {},
  dbOptions: Parameters<typeof makeRecordingDb>[0] = {},
) {
  const recording = makeRecordingDb(dbOptions)
  const env = { ...makeEnv(options), DB: recording.db } as Env
  return { env, ...recording }
}

describe('POST /auth/forgot-password', () => {
  beforeEach(() => vi.clearAllMocks())

  it('email 不存在 -> 200(枚举防护)', async () => {
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue(undefined) },
      passwordResetTokens: { hardDelete: vi.fn(), insert: vi.fn() },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, makeEnv(), '/auth/forgot-password', { email: 'nobody@example.com' })
    expect(res.status).toBe(200)
  })

  it('限流 -> 429 rate_limited', async () => {
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn() },
      passwordResetTokens: { hardDelete: vi.fn(), insert: vi.fn() },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, makeEnv({ rateLimitAllowed: false }), '/auth/forgot-password', {
      email: 'user@example.com',
    })
    expect(res.status).toBe(429)
  })

  it('配置 TURNSTILE_SECRET 但缺 turnstileToken -> 401 captcha_required(不签发重置 token)', async () => {
    const app = makeApp(registerSessionAuthRoutes)
    const env = {
      ...makeEnv(),
      TURNSTILE_SITE_KEY: 'turnstile-site-key',
      TURNSTILE_SECRET: 'turnstile-secret',
    } as unknown as Env
    const res = await post(app, env, '/auth/forgot-password', { email: 'user@example.com' })
    expect(res.status).toBe(401)
    expect(((await res.json()) as { code: string }).code).toBe('captcha_required')
    expect(createResetToken).not.toHaveBeenCalled()
  })

  it('email 存在 -> 200 + 发 password_reset 邮件', async () => {
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    const inserts: unknown[][] = []
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ id: 'email-1', userId: 'user-1' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes)
    const env = issuingEnv({ emailSend, auditSend }, inserts)
    const res = await post(app, env, '/auth/forgot-password', { email: 'user@example.com' })
    expect(res.status).toBe(200)
    expect(loadPqSigner).toHaveBeenCalledWith(
      expect.objectContaining({ tenantId: 'tenant-1' }),
      expect.any(String),
    )
    expect(createResetToken).toHaveBeenCalledWith(
      'user-1',
      expect.objectContaining({ kid: 'pq_k1' }),
      expect.objectContaining({
        issuer: 'https://tenant-1.xid.dev',
        tenantId: 'tenant-1',
        context: expect.objectContaining({ emailHash: 'hash-of-token' }),
      }),
    )
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.token_issued',
        tenantId: 'tenant-1',
        payload: expect.objectContaining({
          purpose: 'password_reset',
          issuer: 'https://tenant-1.xid.dev',
          kid: 'pq_k1',
        }),
      }),
    )
    const auditPayload = JSON.stringify(auditSend.mock.calls[0]?.[0]?.payload)
    expect(auditPayload).not.toContain('reset.token.sig')
    expect(auditPayload).not.toContain('jti-1')
    expect(auditPayload).not.toContain('https://tenant-1.xid.dev/reset-password')
    expect(inserts).toEqual([
      [
        expect.any(String),
        'tenant-1',
        'user-1',
        'hash-of-token',
        'password_reset',
        expect.any(Number),
        expect.any(Number),
        'tenant-1',
        'email-1',
        'user-1',
        'user@example.com',
      ],
    ])
    expect(JSON.stringify(inserts)).not.toContain('reset.token.sig')
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'password_reset',
        payload: expect.objectContaining({
          link: expect.stringContaining('/reset-password#token='),
        }),
      }),
    )
  })

  it('root Hosted UI 请求使用 hostedAuthOrigin 生成 reset 链接', async () => {
    const emailSend = vi.fn()
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ userId: 'user-1' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: {
        ...makeTenant('default', 'https://xid.dev'),
        issuer: 'https://xid.dev',
      } as never,
    })
    const res = await post(app, issuingEnv({ emailSend }), 'https://xid.dev/auth/forgot-password', {
      email: 'user@example.com',
    })
    expect(res.status).toBe(200)
    expect(createResetToken).toHaveBeenCalledWith(
      'user-1',
      expect.objectContaining({ kid: 'pq_k1' }),
      expect.objectContaining({ issuer: 'https://xid.dev', tenantId: 'default' }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'password_reset',
        payload: expect.objectContaining({
          link: 'https://xid.dev/reset-password#token=reset.token.sig',
        }),
      }),
    )
  })

  it('root Hosted UI forgot-password 先按 email resolver 切到 default organization', async () => {
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    const defaultTenant = {
      ...makeTenant('default', 'https://xid.dev'),
      issuer: 'https://xid.dev',
    }
    vi.mocked(resolveInstanceLogin).mockResolvedValue({
      ok: true,
      value: { status: 'ready', tenant: defaultTenant },
    } as never)
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ userId: 'admin-user' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: {
        ...makeTenant('root', 'https://xid.dev'),
        issuer: 'https://xid.dev',
        resolution: { unresolvedRoot: true },
      } as never,
    })
    const res = await post(
      app,
      issuingEnv({ emailSend, auditSend }),
      'https://xid.dev/auth/forgot-password',
      {
        email: 'admin@example.test',
      },
    )
    expect(res.status).toBe(200)
    expect(resolveInstanceLogin).toHaveBeenCalledWith(expect.any(Request), expect.anything(), {
      kind: 'email',
      value: 'admin@example.test',
    })
    expect(createResetToken).toHaveBeenCalledWith(
      'admin-user',
      expect.objectContaining({ kid: 'pq_k1' }),
      expect.objectContaining({ issuer: 'https://xid.dev', tenantId: 'default' }),
    )
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.token_issued',
        tenantId: 'default',
        payload: expect.objectContaining({
          purpose: 'password_reset',
          issuer: 'https://xid.dev',
          kid: 'pq_k1',
        }),
      }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'password_reset',
        payload: expect.objectContaining({
          link: 'https://xid.dev/reset-password#token=reset.token.sig',
        }),
      }),
    )
  })

  it('root Hosted UI forgot-password 带 organizationId 时按选中 organization 签发 reset token', async () => {
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    const selectedTenant = {
      ...makeTenant('selected', 'https://xid.dev'),
      tenantId: 'org-selected',
      issuer: 'https://xid.dev',
    }
    vi.mocked(resolveTenantContextById).mockResolvedValue({
      ok: true,
      value: { status: 'resolved', tenant: selectedTenant },
    } as never)
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ userId: 'selected-user' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: {
        ...makeTenant('root', 'https://xid.dev'),
        issuer: 'https://xid.dev',
        resolution: { unresolvedRoot: true },
      } as never,
    })
    const res = await post(
      app,
      issuingEnv({ emailSend, auditSend }),
      'https://xid.dev/auth/forgot-password',
      {
        email: 'user@example.com',
        organizationId: 'org-selected',
      },
    )
    expect(res.status).toBe(200)
    expect(resolveTenantContextById).toHaveBeenCalledWith(
      expect.any(Request),
      expect.anything(),
      'org-selected',
    )
    expect(resolveInstanceLogin).not.toHaveBeenCalled()
    expect(createResetToken).toHaveBeenCalledWith(
      'selected-user',
      expect.objectContaining({ kid: 'pq_k1' }),
      expect.objectContaining({ issuer: 'https://xid.dev', tenantId: 'org-selected' }),
    )
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.token_issued',
        tenantId: 'org-selected',
        payload: expect.objectContaining({
          purpose: 'password_reset',
          issuer: 'https://xid.dev',
          kid: 'pq_k1',
        }),
      }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'password_reset',
        payload: expect.objectContaining({
          tenantId: 'org-selected',
          link: 'https://xid.dev/reset-password#token=reset.token.sig',
        }),
      }),
    )
  })

  it('password disabled -> 200 枚举防护 + 策略拒绝审计 + 不签发 reset token', async () => {
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ userId: 'user-1' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const tenant = makeTenant()
    tenant.policy.hostedAuth.password = {
      enabled: false,
      allowLogin: false,
      allowUserCreation: false,
      requireEmailVerification: true,
    }
    const app = makeApp(registerSessionAuthRoutes, { tenant: tenant as never })
    const res = await post(app, makeEnv({ emailSend, auditSend }), '/auth/forgot-password', {
      email: 'user@example.com',
    })
    expect(res.status).toBe(200)
    expect(createResetToken).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.policy_denied',
        tenantId: 'tenant-1',
        payload: expect.objectContaining({
          method: 'password',
          action: 'login',
          reason: 'method_disabled',
          identifierType: 'email',
          emailDomain: 'example.com',
          path: '/auth/forgot-password',
        }),
      }),
    )
  })

  it('forceSso -> 200 枚举防护 + 策略拒绝审计 + 不签发 reset token', async () => {
    const emailSend = vi.fn()
    const auditSend = vi.fn()
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ userId: 'user-1' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const tenant = makeTenant()
    tenant.policy.hostedAuth.forceSso = true
    const app = makeApp(registerSessionAuthRoutes, { tenant: tenant as never })
    const res = await post(app, makeEnv({ emailSend, auditSend }), '/auth/forgot-password', {
      email: 'user@example.com',
    })
    expect(res.status).toBe(200)
    expect(createResetToken).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.policy_denied',
        tenantId: 'tenant-1',
        payload: expect.objectContaining({
          method: 'password',
          action: 'login',
          reason: 'force_sso',
          identifierType: 'email',
          emailDomain: 'example.com',
          path: '/auth/forgot-password',
        }),
      }),
    )
  })

  it('root 入口邮箱匹配多个组织 -> 每个组织各自签发重置链接,仍返回 200', async () => {
    const emailSend = vi.fn()
    const tenantA = { ...makeTenant('tenant-a', 'https://xid.dev'), issuer: 'https://xid.dev' }
    const tenantB = { ...makeTenant('tenant-b', 'https://xid.dev'), issuer: 'https://xid.dev' }
    vi.mocked(resolveInstanceLogin).mockResolvedValue({
      ok: true,
      value: {
        status: 'ambiguous',
        matchedBy: 'email',
        matches: [
          { tenantId: 'tenant-a', slug: 'a', name: 'A', issuer: 'https://xid.dev' },
          { tenantId: 'tenant-b', slug: 'b', name: 'B', issuer: 'https://xid.dev' },
        ],
      },
    } as never)
    vi.mocked(resolveTenantContextById).mockImplementation(
      async (_req, _env, id) =>
        ({
          ok: true,
          value: { status: 'resolved', tenant: id === 'tenant-a' ? tenantA : tenantB },
        }) as never,
    )
    vi.mocked(createTenantDb).mockImplementation(
      (_d1, tenant) =>
        ({
          userEmails: {
            findOne: vi.fn().mockResolvedValue({ userId: `user-of-${tenant.tenantId}` }),
          },
          passwordResetTokens: {
            hardDelete: vi.fn().mockResolvedValue(undefined),
          },
        }) as unknown as ReturnType<typeof createTenantDb>,
    )
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: {
        ...makeTenant('root', 'https://xid.dev'),
        resolution: { kind: 'instance_entry', unresolvedRoot: true },
      } as never,
    })

    const res = await post(app, issuingEnv({ emailSend }), 'https://xid.dev/auth/forgot-password', {
      email: 'multi@example.com',
    })

    expect(res.status).toBe(200)
    expect(createResetToken).toHaveBeenCalledTimes(2)
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ tenantId: 'tenant-a' }) }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ tenantId: 'tenant-b' }) }),
    )
  })

  it('a recipient removed in one organization before issuance keeps the 200 and the other organization still receives its link', async () => {
    const emailSend = vi.fn()
    const tenantA = { ...makeTenant('tenant-a', 'https://xid.dev'), issuer: 'https://xid.dev' }
    const tenantB = { ...makeTenant('tenant-b', 'https://xid.dev'), issuer: 'https://xid.dev' }
    vi.mocked(resolveInstanceLogin).mockResolvedValue({
      ok: true,
      value: {
        status: 'ambiguous',
        matchedBy: 'email',
        matches: [
          { tenantId: 'tenant-a', slug: 'a', name: 'A', issuer: 'https://xid.dev' },
          { tenantId: 'tenant-b', slug: 'b', name: 'B', issuer: 'https://xid.dev' },
        ],
      },
    } as never)
    vi.mocked(resolveTenantContextById).mockImplementation(
      async (_req, _env, id) =>
        ({
          ok: true,
          value: { status: 'resolved', tenant: id === 'tenant-a' ? tenantA : tenantB },
        }) as never,
    )
    const inserts: unknown[][] = []
    vi.mocked(createTenantDb).mockImplementation((_d1, tenant) => {
      const row = { id: `email-of-${tenant.tenantId}`, userId: `user-of-${tenant.tenantId}` }
      // Tenant A: the address lookup finds the row, then it is gone at issuance.
      const findOne =
        tenant.tenantId === 'tenant-a'
          ? vi.fn().mockResolvedValueOnce(row).mockResolvedValue(undefined)
          : vi.fn().mockResolvedValue(row)
      return {
        userEmails: { findOne },
        passwordResetTokens: {
          hardDelete: vi.fn().mockResolvedValue(undefined),
        },
      } as unknown as ReturnType<typeof createTenantDb>
    })
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: {
        ...makeTenant('root', 'https://xid.dev'),
        resolution: { kind: 'instance_entry', unresolvedRoot: true },
      } as never,
    })

    const env = issuingEnv({ emailSend }, inserts)
    const res = await post(app, env, 'https://xid.dev/auth/forgot-password', {
      email: 'multi@example.com',
    })

    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ ok: true })
    expect(createResetToken).toHaveBeenCalledOnce()
    expect(inserts).toHaveLength(1)
    expect(inserts[0]?.[1]).toBe('tenant-b')
    expect(emailSend).toHaveBeenCalledOnce()
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ tenantId: 'tenant-b' }) }),
    )
  })

  it.each([
    ['has no usable signer', () => vi.mocked(loadPqSigner).mockResolvedValueOnce(null)],
    [
      'fails to sign',
      () => vi.mocked(createResetToken).mockRejectedValueOnce(new Error('sign_failed')),
    ],
  ])(
    'one organization that %s keeps the 200 and the other organization still receives its link',
    async (_label, failFirstSigner) => {
      const emailSend = vi.fn()
      const auditSend = vi.fn()
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      const tenantA = { ...makeTenant('tenant-a', 'https://xid.dev'), issuer: 'https://xid.dev' }
      const tenantB = { ...makeTenant('tenant-b', 'https://xid.dev'), issuer: 'https://xid.dev' }
      vi.mocked(resolveInstanceLogin).mockResolvedValue({
        ok: true,
        value: {
          status: 'ambiguous',
          matchedBy: 'email',
          matches: [
            { tenantId: 'tenant-a', slug: 'a', name: 'A', issuer: 'https://xid.dev' },
            { tenantId: 'tenant-b', slug: 'b', name: 'B', issuer: 'https://xid.dev' },
          ],
        },
      } as never)
      vi.mocked(resolveTenantContextById).mockImplementation(
        async (_req, _env, id) =>
          ({
            ok: true,
            value: { status: 'resolved', tenant: id === 'tenant-a' ? tenantA : tenantB },
          }) as never,
      )
      vi.mocked(createTenantDb).mockImplementation(
        (_d1, tenant) =>
          ({
            userEmails: {
              findOne: vi.fn().mockResolvedValue({
                id: `email-of-${tenant.tenantId}`,
                userId: `user-of-${tenant.tenantId}`,
              }),
            },
            passwordResetTokens: { hardDelete: vi.fn().mockResolvedValue(undefined) },
          }) as unknown as ReturnType<typeof createTenantDb>,
      )
      const app = makeApp(registerSessionAuthRoutes, {
        tenant: {
          ...makeTenant('root', 'https://xid.dev'),
          resolution: { kind: 'instance_entry', unresolvedRoot: true },
        } as never,
      })
      const inserts: unknown[][] = []
      failFirstSigner()

      const res = await post(
        app,
        issuingEnv({ emailSend, auditSend }, inserts),
        'https://xid.dev/auth/forgot-password',
        { email: 'multi@example.com' },
      )

      expect(res.status).toBe(200)
      expect(await res.json()).toEqual({ ok: true })
      expect(inserts).toHaveLength(1)
      expect(inserts[0]?.[1]).toBe('tenant-b')
      expect(auditSend).toHaveBeenCalledOnce()
      expect(emailSend).toHaveBeenCalledOnce()
      expect(emailSend).toHaveBeenCalledWith(
        expect.objectContaining({ payload: expect.objectContaining({ tenantId: 'tenant-b' }) }),
      )
      expect(logged).toHaveBeenCalledOnce()
      expect(logged.mock.calls[0]?.[0]).toMatchObject({
        event: 'password_reset.signer_unavailable',
      })
      expect(JSON.stringify(logged.mock.calls)).not.toMatch(/multi@example\.com|user-of-|email-of-/)
      logged.mockRestore()
    },
  )

  it('a queue failure after signing is not hidden behind the opaque 200', async () => {
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ id: 'email-1', userId: 'user-1' }) },
      passwordResetTokens: { hardDelete: vi.fn().mockResolvedValue(undefined) },
    } as unknown as ReturnType<typeof createTenantDb>)
    const emailSend = vi.fn().mockRejectedValue(new Error('queue_unavailable'))
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, issuingEnv({ emailSend }), '/auth/forgot-password', {
      email: 'user@example.com',
    })

    expect(res.status).toBe(500)
    expect(createResetToken).toHaveBeenCalledOnce()
  })

  it('a genuine failure during issuance is not hidden behind the opaque 200', async () => {
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: {
        findOne: vi
          .fn()
          .mockResolvedValueOnce({ id: 'email-1', userId: 'user-1' })
          .mockRejectedValue(new Error('d1_unavailable')),
      },
      passwordResetTokens: { hardDelete: vi.fn(), insert: vi.fn() },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, makeEnv(), '/auth/forgot-password', { email: 'user@example.com' })

    expect(res.status).toBe(500)
    expect(JSON.stringify(await res.json())).not.toContain('d1_unavailable')
    expect(createResetToken).not.toHaveBeenCalled()
  })

  it('root 上持 A 的 session cookie 为只属于 B 的邮箱找回密码 -> B 收到重置链接', async () => {
    const emailSend = vi.fn()
    const tenantB = { ...makeTenant('tenant-b', 'https://xid.dev'), issuer: 'https://xid.dev' }
    vi.mocked(resolveInstanceLogin).mockResolvedValue({
      ok: true,
      value: { status: 'resolved', matchedBy: 'email', tenant: tenantB },
    } as never)
    vi.mocked(createTenantDb).mockImplementation(
      (_d1, tenant) =>
        ({
          userEmails: {
            findOne: vi
              .fn()
              .mockResolvedValue(tenant.tenantId === 'tenant-b' ? { userId: 'user-b' } : undefined),
          },
          passwordResetTokens: {
            hardDelete: vi.fn().mockResolvedValue(undefined),
          },
        }) as unknown as ReturnType<typeof createTenantDb>,
    )
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: {
        ...makeTenant('tenant-a', 'https://xid.dev'),
        resolution: { kind: 'tenant', sessionDerivedRoot: true },
      } as never,
    })

    const res = await post(app, issuingEnv({ emailSend }), 'https://xid.dev/auth/forgot-password', {
      email: 'only-b@example.com',
    })

    expect(res.status).toBe(200)
    expect(createResetToken).toHaveBeenCalledTimes(1)
    expect(createResetToken).toHaveBeenCalledWith(
      'user-b',
      expect.anything(),
      expect.objectContaining({ tenantId: 'tenant-b' }),
    )
    expect(emailSend).toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ tenantId: 'tenant-b' }) }),
    )
  })

  it('应用续跑上下文写进重置 token,非法 continue 返回 invalid_request', async () => {
    vi.mocked(createTenantDb).mockReturnValue({
      userEmails: { findOne: vi.fn().mockResolvedValue({ userId: 'user-1' }) },
      passwordResetTokens: {
        hardDelete: vi.fn().mockResolvedValue(undefined),
      },
    } as unknown as ReturnType<typeof createTenantDb>)
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, issuingEnv(), '/auth/forgot-password', {
      email: 'user@example.com',
      continue: '/account',
      intent: 'sign-in',
    })
    const rejected = await post(app, issuingEnv(), '/auth/forgot-password', {
      email: 'user@example.com',
      continue: '//evil.example',
    })

    expect(res.status).toBe(200)
    expect(createResetToken).toHaveBeenCalledWith(
      'user-1',
      expect.anything(),
      expect.objectContaining({
        context: expect.objectContaining({ continuePath: '/account', intent: 'sign-in' }),
      }),
    )
    expect(rejected.status).toBe(400)
  })
})

function resetDb(tokenRow: { userId: string; consumedAt: Date | null; expiresAt: Date } | null) {
  return {
    passwordResetTokens: {
      findOne: vi.fn().mockResolvedValue(tokenRow ?? undefined),
      update: vi.fn().mockResolvedValue([]),
    },
    users: {
      findOne: vi.fn().mockResolvedValue({ id: 'user-1', status: 'active', deletedAt: null }),
    },
    userEmails: {
      findOne: vi
        .fn()
        .mockResolvedValue({ id: 'email-1', userId: 'user-1', email: 'user@example.com' }),
      update: vi.fn().mockResolvedValue([]),
    },
    passwords: {
      findOne: vi.fn().mockResolvedValue({ hash: '$argon2id$old' }),
      update: vi.fn().mockResolvedValue([]),
      insert: vi.fn().mockResolvedValue({ id: 'pw-1' }),
    },
    passwordHistory: { insert: vi.fn().mockResolvedValue({ id: 'h-1' }) },
    memberships: {
      findMany: vi
        .fn()
        .mockResolvedValue([
          { id: 'mem-1', userId: 'user-1', orgId: 'tenant-1', status: 'active' },
        ]),
    },
    organizations: {
      findOne: vi.fn().mockResolvedValue({ id: 'tenant-1', status: 'active', deletedAt: null }),
      findMany: vi.fn().mockResolvedValue([{ id: 'tenant-1', status: 'active', deletedAt: null }]),
    },
    sessions: {
      insert: vi.fn().mockResolvedValue({
        id: 'sess-1',
        userId: 'user-1',
        activeOrgId: 'tenant-1',
        authenticatedAt: new Date(),
        expiresAt: new Date(Date.now() + 86400000),
        rememberMe: false,
        isImpersonation: false,
        impersonatorUserId: null,
      }),
    },
  } as unknown as ReturnType<typeof createTenantDb>
}

describe('POST /auth/reset-password', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(validatePasswordLength).mockReturnValue({ ok: true, value: true })
    vi.mocked(checkHibpBreached).mockResolvedValue(false)
    vi.mocked(isPasswordReused).mockResolvedValue(false)
  })

  it('token 过期 -> token_expired', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue({ ok: false, reason: 'expired' })
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, makeEnv(), '/auth/reset-password', {
      token: 'expired.token',
      password: 'NewStrongPass1',
    })
    expect(((await res.json()) as { code: string }).code).toBe('token_expired')
    expect(verifyResetToken).toHaveBeenCalledWith(
      'expired.token',
      expect.objectContaining({ tenantId: 'tenant-1' }),
    )
  })

  it('token 无效(签名错误) -> token_invalid', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue({ ok: false, reason: 'invalid' })
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, makeEnv(), '/auth/reset-password', {
      token: 'forged.token',
      password: 'NewStrongPass1',
    })
    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
  })

  it('HIBP 命中 -> password_breached', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    vi.mocked(checkHibpBreached).mockResolvedValue(true)
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, makeEnv(), '/auth/reset-password', {
      token: 'valid.token',
      password: 'Password12345',
    })
    expect(((await res.json()) as { code: string }).code).toBe('password_breached')
  })

  it('happy -> 200 + 撤销旧 session 与 refresh family 后签发新 session', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, statements, batch } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ ok: true, redirectUrl: '/console' })
    expect(batch).toHaveBeenCalledOnce()
    const sql = statements.map((statement) => statement.sql).join('\n')
    expect(sql).toContain('UPDATE sessions')
    expect(sql).toContain("'pending_mfa', 'pending_mfa_setup'")
    expect(sql).toContain('INSERT OR IGNORE INTO access_token_revocations')
    expect(sql).toContain('family_revoked_at = ?')
    for (const statement of statements) {
      expect(statement.binds).toContain('tenant-1')
      expect(statement.binds).toContain('user-1')
    }
    expect(batch.mock.invocationCallOrder[0]).toBeLessThan(
      vi.mocked(db.sessions.insert).mock.invocationCallOrder[0] ?? 0,
    )
  })

  it('token 携带 application 续跑上下文 -> redirectUrl 回到暂存的 /authorize', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(
      validReset({
        clientId: 'app-1',
        continuePath: '/authorize?authz_request_id=authz-1&client_id=app-1',
      }),
    )
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, resetEnv().env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      ok: true,
      redirectUrl: '/authorize?authz_request_id=authz-1&client_id=app-1',
    })
  })

  it('token 续跑上下文被篡改为外部地址 -> token_invalid,不消费 token', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(
      validReset({ continuePath: 'https://evil.example/' }),
    )
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, batch } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
    expect(batch).not.toHaveBeenCalled()
  })

  it('Email proof and initial membership ride in the redemption batch, before the password write', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const { env, statements, batch } = resetEnv({}, { hadPassword: false })
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(200)
    expect(batch).toHaveBeenCalledOnce()
    const sqls = statements.map((statement) => statement.sql)
    const proof = sqls.findIndex((sql) => sql.includes('UPDATE user_emails'))
    const membership = sqls.findIndex((sql) => sql.includes('INSERT INTO memberships'))
    const password = sqls.findIndex((sql) => sql.includes('INSERT INTO password_history'))
    expect(proof).toBeGreaterThanOrEqual(0)
    expect(membership).toBeGreaterThan(proof)
    expect(password).toBeGreaterThan(membership)
    expect(sqls[proof]).toContain('primary_email_id = ?')
    expect(sqls[membership]).toContain("provisioned_by = 'hosted_password'")
    expect(statements[membership]?.binds).toEqual(
      expect.arrayContaining(['tenant-1', 'user-1', 'email-1']),
    )
  })

  it('a continuation that skips default membership omits the membership statement', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(
      validReset({ continuePath: '/create-organization' }),
    )
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const { env, statements } = resetEnv({}, { hadPassword: false })
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(200)
    const sqls = statements.map((statement) => statement.sql)
    expect(sqls.some((sql) => sql.includes('UPDATE user_emails'))).toBe(true)
    expect(sqls.some((sql) => sql.includes('INSERT INTO memberships'))).toBe(false)
  })

  it('Email proof continuation 为无密码用户设置首个密码并签发 session', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(db.passwords.findOne).mockResolvedValue(undefined)
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, statements } = resetEnv({}, { hadPassword: false })
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'proof-issued.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(200)
    const insert = statements.find((statement) => statement.sql.includes('INSERT INTO passwords'))
    expect(insert?.binds).toEqual(
      expect.arrayContaining(['tenant-1', 'user-1', '$argon2id$h', 'pwd-reuse:v1:test']),
    )
    expect(statements.at(-1)?.sql).toContain('SET consumed_at')
    expect(db.sessions.insert).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
      }),
    )
  })

  it('forceSso valid token -> invalid_credentials 且不消费 token 不改密码不签发 session', async () => {
    const auditSend = vi.fn()
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(createTenantDb).mockReturnValue(db)
    const tenant = makeTenant()
    tenant.policy.hostedAuth.forceSso = true
    const app = makeApp(registerSessionAuthRoutes, { tenant: tenant as never })
    const { env, batch } = resetEnv({ auditSend })
    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(401)
    expect(((await res.json()) as { code: string }).code).toBe('invalid_credentials')
    expect(batch).not.toHaveBeenCalled()
    expect(db.sessions.insert).not.toHaveBeenCalled()
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.policy_denied',
        tenantId: 'tenant-1',
        payload: expect.objectContaining({
          method: 'password',
          action: 'login',
          reason: 'force_sso',
          path: '/auth/reset-password',
        }),
      }),
    )
  })

  it('root 入口 instance issuer token -> 按 tenant_id hint 重置密码', async () => {
    const resolvedTenant = makeTenant('tenant-resolved', 'https://xid.dev')
    resolvedTenant.issuer = 'https://xid.dev'
    vi.mocked(resolveTenantContextByIssuer).mockResolvedValue({
      ok: true,
      value: { status: 'resolved', tenant: resolvedTenant },
    } as never)
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const rootTenant = {
      ...makeTenant('tenant-entry', 'https://xid.dev'),
      rpId: 'xid.dev',
      resolution: { kind: 'instance_entry', primaryDomain: 'xid.dev', unresolvedRoot: true },
    }
    const app = makeApp(registerSessionAuthRoutes, { tenant: rootTenant as never })
    const { env } = resetEnv()
    const token = unsignedResetTokenPayload({
      iss: 'https://xid.dev',
      sub: 'user-1',
      jti: 'jti-1',
      exp: Math.floor(Date.now() / 1000) + 900,
      tenant_id: 'tenant-resolved',
    })

    const res = await post(app, env, 'https://xid.dev/auth/reset-password', {
      token,
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(200)
    expect(resolveTenantContextByIssuer).toHaveBeenCalledWith(
      expect.any(Request),
      env,
      'https://xid.dev',
      { tenantId: 'tenant-resolved' },
    )
    expect(createTenantDb).toHaveBeenCalledWith(env.DB, resolvedTenant)
  })

  it('deleted user valid token -> invalid_credentials 且不消费 token 不改密码', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(db.users.findOne).mockResolvedValue(undefined)
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, batch } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)
    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(401)
    expect(((await res.json()) as { code: string }).code).toBe('invalid_credentials')
    expect(batch).not.toHaveBeenCalled()
  })

  it('token DB 无记录(跨租户/重放)-> token_invalid', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    // B 上下文 findOne 返回 undefined(查不到 A 的 reset token)。
    vi.mocked(createTenantDb).mockReturnValue(resetDb(null))
    const tenant = makeTenant('tenant-B')
    tenant.issuer = 'https://b.xid.dev'
    tenant.rpId = 'b.xid.dev'
    const app = makeApp(registerSessionAuthRoutes, {
      tenant: tenant as never,
    })
    const res = await post(app, makeEnv(), '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })
    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
  })
  it('recipient email bound at issuance no longer belongs to the user -> token_invalid, token not consumed, password unchanged', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(db.userEmails.findOne).mockResolvedValue(undefined)
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, batch } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
    expect(batch).not.toHaveBeenCalled()
    expect(db.sessions.insert).not.toHaveBeenCalled()
  })

  it('rejects a legacy link without email_id before any email lookup or write', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset({ emailId: null }))
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, batch } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
    expect(db.userEmails.findOne).not.toHaveBeenCalled()
    expect(batch).not.toHaveBeenCalled()
    expect(db.sessions.insert).not.toHaveBeenCalled()
  })

  it('token without a recipient email hash -> token_invalid, token not consumed', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset({ emailHash: null }))
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const { env, batch } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
    expect(batch).not.toHaveBeenCalled()
  })

  it('recipient email domain blocked by tenant policy after issuance -> policy-denied audit, token not consumed, password unchanged', async () => {
    const auditSend = vi.fn()
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(createTenantDb).mockReturnValue(db)
    const tenant = makeTenant()
    tenant.policy.hostedAuth.blockedEmailDomains = ['example.com']
    const app = makeApp(registerSessionAuthRoutes, { tenant: tenant as never })
    const { env, batch } = resetEnv({ auditSend })

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(res.status).toBe(401)
    expect(batch).not.toHaveBeenCalled()
    expect(db.sessions.insert).not.toHaveBeenCalled()
    expect(auditSend).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'auth.policy_denied',
        payload: expect.objectContaining({ reason: 'email_domain_blocked' }),
      }),
    )
  })

  it('lost concurrent redemption (consume changes 0 rows) -> token_invalid, no session issued', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    const db = resetDb({
      userId: 'user-1',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 900000),
    })
    vi.mocked(createTenantDb).mockReturnValue(db)
    const { env, batch } = resetEnv({}, { consumed: false })
    const app = makeApp(registerSessionAuthRoutes)

    const res = await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(((await res.json()) as { code: string }).code).toBe('token_invalid')
    expect(batch).toHaveBeenCalledOnce()
    expect(db.sessions.insert).not.toHaveBeenCalled()
  })

  it('every batch statement requires a redeemable token and the bound email; consume runs last', async () => {
    vi.mocked(verifyResetToken).mockResolvedValue(validReset())
    vi.mocked(createTenantDb).mockReturnValue(
      resetDb({ userId: 'user-1', consumedAt: null, expiresAt: new Date(Date.now() + 900000) }),
    )
    const { env, statements } = resetEnv()
    const app = makeApp(registerSessionAuthRoutes)

    await post(app, env, '/auth/reset-password', {
      token: 'valid.token',
      password: 'NewStrongPass1',
    })

    expect(statements.length).toBeGreaterThan(1)
    for (const statement of statements) {
      expect(statement.sql).toContain('consumed_at IS NULL')
      expect(statement.sql).toContain('FROM user_emails')
      expect(statement.binds).toEqual(expect.arrayContaining(['email-1', 'user@example.com']))
    }
    expect(statements.at(-1)?.sql).toContain('SET consumed_at')
  })
})
