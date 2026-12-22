// 密码认证测试:hashPassword/verifyPassword/checkHibpBreached/
// isPasswordReused/createResetToken/verifyResetToken。
// Web Crypto 用 Node 全局真实实现;HIBP fetch 用 fake;D1 用最小 fake。

import { describe, it, expect, vi, afterEach } from 'vitest'
import {
  validatePasswordLength,
  hashPassword,
  verifyPassword,
  checkHibpBreached,
  createResetToken,
  isPasswordReused,
  passwordReuseTag,
  verifyResetToken,
} from '../password'
import type { TenantContext } from '@xid-kit/types'
import { makeFakeD1, TENANT } from '../../me/__tests__/harness'
import { loadPqSigner } from '../../oidc/shared'
import {
  buildTestTenant,
  CLASSICAL_TEST_KID,
  signClassicalTestJwt,
  signPqTestJwt,
} from '../../oidc/__tests__/helpers'

// pepper: 32 字节随机,base64url 编码(版本 1 格式)
const PEPPER_BYTES = new Uint8Array(32).fill(0xab) // 固定测试 pepper

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

const PEPPER = base64UrlEncode(PEPPER_BYTES)

// ---- validatePasswordLength ----
describe('validatePasswordLength', () => {
  it('短于 12 -> too_short', () => {
    const res = validatePasswordLength('short')
    expect(res.ok).toBe(false)
    if (!res.ok) expect(res.error.reason).toBe('too_short')
  })

  it('长于 128 -> too_long', () => {
    const res = validatePasswordLength('a'.repeat(129))
    expect(res.ok).toBe(false)
    if (!res.ok) expect(res.error.reason).toBe('too_long')
  })

  it('12-128 字符 -> ok', () => {
    expect(validatePasswordLength('ValidPass123').ok).toBe(true)
    expect(validatePasswordLength('a'.repeat(128)).ok).toBe(true)
  })
})

// ---- hashPassword + verifyPassword ----
describe('hashPassword + verifyPassword', () => {
  it('哈希后可验证正确密码', async () => {
    const password = 'CorrectPassword123!'
    const { hash, algo } = await hashPassword(password, PEPPER)
    expect(algo).toBe('argon2id')
    expect(hash).toContain('$argon2id$')
    const valid = await verifyPassword(password, hash, algo, PEPPER)
    expect(valid).toBe(true)
  }, 30000)

  it('错误密码验证失败', async () => {
    const { hash, algo } = await hashPassword('CorrectPassword123!', PEPPER)
    const valid = await verifyPassword('WrongPassword123!', hash, algo, PEPPER)
    expect(valid).toBe(false)
  }, 30000)

  it('不同 pepper 验证失败', async () => {
    const otherPepper = base64UrlEncode(new Uint8Array(32).fill(0x11))
    const { hash, algo } = await hashPassword('CorrectPassword123!', PEPPER)
    const valid = await verifyPassword('CorrectPassword123!', hash, algo, otherPepper)
    expect(valid).toBe(false)
  }, 30000)

  it('损坏的 hash 返回 false 不抛(dummy 消耗)', async () => {
    const valid = await verifyPassword('SomePassword1234', 'not-a-valid-hash', 'argon2id', PEPPER)
    expect(valid).toBe(false)
  }, 30000)

  // 存量 hash 兼容 fixture:由 @noble/hashes 1.4.0 按同一编码规则产出。
  // 换 KDF 库或参数导致存量密码全部登录失败时,这条先红。
  it('验证既有 argon2id fixture(跨 KDF 库版本不变)', async () => {
    const stored =
      '$argon2id$v=19$m=65536,t=3,p=1$AwoRGB8mLTQ7QklQV15lbA$UBgn0t679HfoQKD08agMPuwwSboKff_TNkKZ4_gFsHU'
    expect(await verifyPassword('LegacyStoredPass123!', stored, 'argon2id', PEPPER)).toBe(true)
    expect(await verifyPassword('WrongStoredPass123!', stored, 'argon2id', PEPPER)).toBe(false)
  }, 30000)
})

// ---- checkHibpBreached ----
describe('checkHibpBreached', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('HIBP 返回命中 suffix -> breached=true', async () => {
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    // prefix=5BAA6, suffix=1E4C9B93F3F0682250B6CF8331B7EE68FD8
    const mockText = '1E4C9B93F3F0682250B6CF8331B7EE68FD8:12345\n'
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, text: async () => mockText }))
    const result = await checkHibpBreached('password')
    expect(result).toBe(true)
  })

  it('HIBP 未命中 -> breached=false', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, text: async () => 'AAAAA:1\n' }))
    const result = await checkHibpBreached('password')
    expect(result).toBe(false)
  })

  it('HIBP 请求带超时信号,超时 fail-open -> breached=false', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockRejectedValue(new DOMException('The operation timed out.', 'TimeoutError'))
    vi.stubGlobal('fetch', fetchMock)

    const result = await checkHibpBreached('password')

    expect(result).toBe(false)
    expect(fetchMock.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal)
  })

  it('HIBP 网络失败 fail-open -> breached=false', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('network error')))
    const result = await checkHibpBreached('password')
    expect(result).toBe(false)
  })
})

// ---- isPasswordReused ----
describe('isPasswordReused', () => {
  function passwordRow(reuseTag: string): Record<string, unknown> {
    return {
      id: 'pw_1',
      tenant_id: TENANT.tenantId,
      user_id: 'u_1',
      hash: '$argon2id$v=19$m=65536,t=3,p=1$old$old',
      algo: 'argon2id',
      pepper_version: 1,
      reuse_tag: reuseTag,
      breached: 0,
      breach_checked_at: null,
      created_at: Date.now(),
      updated_at: Date.now(),
    }
  }

  function historyRow(reuseTag: string, createdAt: number): Record<string, unknown> {
    return {
      id: crypto.randomUUID(),
      tenant_id: TENANT.tenantId,
      user_id: 'u_1',
      hash: '$argon2id$v=19$m=65536,t=3,p=1$old$old',
      reuse_tag: reuseTag,
      created_at: createdAt,
    }
  }

  it('rejects reusing the current password via reuse tag without Argon2 history scan', async () => {
    const password = 'CurrentReuse123!'
    const reuseTag = await passwordReuseTag(password, PEPPER)
    const db = makeFakeD1({ passwords: [passwordRow(reuseTag)], password_history: [] })

    const result = await isPasswordReused({
      ctx: TENANT,
      d1: db,
      userId: 'u_1',
      newPassword: password,
      pepperRaw: PEPPER,
    })

    expect(result).toBe(true)
  })

  it('rejects reusing a recent password history tag', async () => {
    const password = 'HistoryReuse123!'
    const reuseTag = await passwordReuseTag(password, PEPPER)
    const db = makeFakeD1({
      passwords: [passwordRow(await passwordReuseTag('DifferentCurrent123!', PEPPER))],
      password_history: [historyRow(reuseTag, Date.now())],
    })

    const result = await isPasswordReused({
      ctx: TENANT,
      d1: db,
      userId: 'u_1',
      newPassword: password,
      pepperRaw: PEPPER,
    })

    expect(result).toBe(true)
  })
})

// ---- createResetToken + verifyResetToken ----
describe('createResetToken + verifyResetToken', () => {
  const NOW = () => Math.floor(Date.now() / 1000)

  async function makeResetSigner() {
    const { ctx, kekB64 } = await buildTestTenant()
    const signer = await loadPqSigner(ctx, kekB64)
    if (!signer) throw new Error('runtime lacks native ML-DSA-65')
    return { ctx, kekB64, signer }
  }

  function resetClaims(ctx: TenantContext, overrides: Record<string, unknown> = {}) {
    return {
      iss: ctx.issuer,
      sub: 'u_1',
      jti: 'jti-1',
      iat: NOW(),
      exp: NOW() + 900,
      purpose: 'password_reset',
      tenant_id: ctx.tenantId,
      ...overrides,
    }
  }

  it('signs an ML-DSA-65 link token that verifies with userId and jti', async () => {
    const { ctx, signer } = await makeResetSigner()
    const { token, tokenHash, expiresAt, jti } = await createResetToken('u_1', signer, {
      issuer: ctx.issuer,
      tenantId: ctx.tenantId,
    })
    const [header] = token.split('.')
    expect(JSON.parse(atob(header!.replace(/-/g, '+').replace(/_/g, '/')))).toEqual({
      alg: 'ML-DSA-65',
      kid: signer.kid,
      typ: 'xid-link+jwt',
    })
    expect(tokenHash).toMatch(/^[0-9a-f]{64}$/)
    expect(expiresAt.getTime()).toBeGreaterThan(Date.now())

    const res = await verifyResetToken(token, ctx)
    expect(res).toMatchObject({ ok: true, userId: 'u_1', jti })
  })

  it('rejects a token for another issuer or Tenant', async () => {
    const { ctx, signer } = await makeResetSigner()
    const { token } = await createResetToken('u_1', signer, {
      issuer: ctx.issuer,
      tenantId: ctx.tenantId,
    })
    expect(await verifyResetToken(token, { ...ctx, issuer: 'https://other.example.com' })).toEqual({
      ok: false,
      reason: 'invalid',
    })
    expect(await verifyResetToken(token, { ...ctx, tenantId: 't_other' })).toEqual({
      ok: false,
      reason: 'invalid',
    })
  })

  it('rejects a tampered payload', async () => {
    const { ctx, signer } = await makeResetSigner()
    const { token } = await createResetToken('u_1', signer, {
      issuer: ctx.issuer,
      tenantId: ctx.tenantId,
    })
    const parts = token.split('.')
    const tampered = `${parts[0]}.${base64UrlEncode(
      new TextEncoder().encode(JSON.stringify(resetClaims(ctx, { sub: 'u_evil' }))),
    )}.${parts[2]}`
    expect(await verifyResetToken(tampered, ctx)).toEqual({ ok: false, reason: 'invalid' })
  })

  it('reports expired only for a genuine token past exp plus tolerance', async () => {
    const { ctx, kekB64 } = await makeResetSigner()
    const expired = await signPqTestJwt(
      ctx,
      kekB64,
      resetClaims(ctx, { iat: NOW() - 1000, exp: NOW() - 61 }),
      'xid-link+jwt',
    )
    expect(await verifyResetToken(expired, ctx)).toEqual({ ok: false, reason: 'expired' })
  })

  it('rejects a genuine ES256 token naming the classical or the PQ kid', async () => {
    const { ctx, signer } = await makeResetSigner()
    for (const kid of [CLASSICAL_TEST_KID, signer.kid]) {
      const classical = await signClassicalTestJwt(resetClaims(ctx), {
        kid,
        typ: 'xid-link+jwt',
      })
      expect(await verifyResetToken(classical, ctx)).toEqual({ ok: false, reason: 'invalid' })
    }
  })

  it('rejects another typ, another purpose and a next key; accepts a retiring key', async () => {
    const { ctx, kekB64 } = await makeResetSigner()
    const accessTyp = await signPqTestJwt(ctx, kekB64, resetClaims(ctx), 'at+jwt')
    const idTyp = await signPqTestJwt(ctx, kekB64, resetClaims(ctx), 'JWT')
    const otherPurpose = await signPqTestJwt(
      ctx,
      kekB64,
      resetClaims(ctx, { purpose: 'magic_link' }),
      'xid-link+jwt',
    )
    for (const token of [accessTyp, idTyp, otherPurpose]) {
      expect(await verifyResetToken(token, ctx)).toEqual({ ok: false, reason: 'invalid' })
    }
    const valid = await signPqTestJwt(ctx, kekB64, resetClaims(ctx), 'xid-link+jwt')
    const withStatus = (status: 'next' | 'retiring'): TenantContext => ({
      ...ctx,
      pqSigningKeys: ctx.pqSigningKeys?.map((key) => ({ ...key, status })),
    })
    expect(await verifyResetToken(valid, withStatus('next'))).toEqual({
      ok: false,
      reason: 'invalid',
    })
    expect(await verifyResetToken(valid, withStatus('retiring'))).toMatchObject({ ok: true })
  })

  it('rejects malformed tokens as invalid', async () => {
    const { ctx } = await makeResetSigner()
    for (const token of ['bad.format', 'not-a-token']) {
      expect(await verifyResetToken(token, ctx)).toEqual({ ok: false, reason: 'invalid' })
    }
  })
})
