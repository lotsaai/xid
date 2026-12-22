// email-verify-token 单元测试:JWT 验签与 jti 一次性消费。
import { describe, expect, it, vi, beforeAll } from 'vitest'
import type { JwtClaims } from '@xid-kit/crypto'
import { createTenantDb } from '@xid-kit/db'
import type { TenantVar } from '../../lib/types'
import { sha256Hex } from '@xid-kit/crypto'
import {
  consumeEmailVerifyToken,
  issueEmailVerification,
  verifyEmailVerifyJwt,
} from '../email-verify-token'
import {
  buildTestTenant,
  CLASSICAL_TEST_KID,
  signClassicalTestJwt,
  signPqTestJwt,
} from '../../oidc/__tests__/helpers'

vi.mock('@xid-kit/crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xid-kit/crypto')>()
  return { ...actual, sha256Hex: vi.fn().mockResolvedValue('hash_jti') }
})

vi.mock('@xid-kit/db', () => ({
  createTenantDb: vi.fn(),
  schema: {
    verificationTokens: {
      tokenHash: 'tokenHash',
      userId: 'userId',
      purpose: 'purpose',
      consumedAt: 'consumedAt',
      expiresAt: 'expiresAt',
    },
  },
}))

let TENANT: TenantVar
let KEK: string

function signedClaims(claims: Record<string, unknown>, exp = Math.floor(Date.now() / 1000) + 900) {
  return {
    iss: TENANT.issuer,
    tenant_id: TENANT.tenantId,
    iat: exp - 900,
    exp,
    ...claims,
  } as JwtClaims
}

// A genuine XID email verification link token signed by the tenant's active ML-DSA-65 key.
function sign(claims: Record<string, unknown>, exp?: number): Promise<string> {
  return signPqTestJwt(TENANT, KEK, signedClaims(claims, exp), 'xid-link+jwt')
}

beforeAll(async () => {
  const built = await buildTestTenant()
  TENANT = { ...built.ctx, policy: {} } as TenantVar
  KEK = built.kekB64
})

describe('verifyEmailVerifyJwt', () => {
  it('returns jti, userId, and exact email hash when JWT verifies', async () => {
    const emailHash = 'a'.repeat(64)
    const token = await sign({
      sub: 'user_1',
      jti: 'jti_abc',
      purpose: 'email_verification',
      email_hash: emailHash,
      intent: 'sign-up',
    })
    await expect(verifyEmailVerifyJwt(TENANT, token)).resolves.toEqual({
      jti: 'jti_abc',
      userId: 'user_1',
      emailHash,
      intent: 'sign-up',
      applicationClientId: null,
      continuePath: '/create-organization',
      invitationId: null,
    })
  })

  it('accepts a canonical invitation locator without preserving a raw invitation path', async () => {
    const emailHash = 'a'.repeat(64)
    const token = await sign({
      sub: 'user_1',
      jti: 'jti_abc',
      purpose: 'email_verification',
      email_hash: emailHash,
      intent: 'sign-up',
      continue_path: '/console',
      invitation_id: 'invitation_1',
    })

    await expect(verifyEmailVerifyJwt(TENANT, token)).resolves.toEqual({
      jti: 'jti_abc',
      userId: 'user_1',
      emailHash,
      intent: 'sign-up',
      continuePath: '/console',
      applicationClientId: null,
      invitationId: 'invitation_1',
    })
  })

  it.each([
    {
      name: 'client-bound product sign-up',
      flow: {
        intent: 'sign-up',
        continue_path: '/authorize?authz_request_id=req_1&client_id=client_1',
        client_id: 'client_1',
      },
    },
    {
      name: 'Application sign-up without client binding',
      flow: {
        intent: 'application-sign-up',
        continue_path: '/authorize?authz_request_id=req_1',
      },
    },
    {
      name: 'mismatched Application client binding',
      flow: {
        intent: 'application-sign-up',
        continue_path: '/authorize?authz_request_id=req_1&client_id=other_client',
        client_id: 'client_1',
      },
    },
    {
      name: 'unbound authorize continuation',
      flow: {
        intent: 'sign-in',
        continue_path: '/authorize?authz_request_id=req_1',
      },
    },
    {
      name: 'raw invitation capability path',
      flow: {
        intent: 'sign-up',
        continue_path: '/accept-invitation?token=raw-secret',
        invitation_id: 'invitation_1',
      },
    },
  ])('rejects an invalid signed flow contract: $name', async ({ flow }) => {
    const token = await sign({
      sub: 'user_1',
      jti: 'jti_abc',
      purpose: 'email_verification',
      email_hash: 'a'.repeat(64),
      ...flow,
    })

    await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })

  it('rejects a token without the exact email_hash target', async () => {
    const token = await sign({ sub: 'user_1', jti: 'jti_abc', purpose: 'email_verification' })
    await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })

  it('throws token_expired for a genuine token past exp', async () => {
    const token = await sign(
      { sub: 'user_1', jti: 'jti', purpose: 'email_verification', email_hash: 'a'.repeat(64) },
      Math.floor(Date.now() / 1000) - 61,
    )
    await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
      code: 'token_expired',
    })
  })

  it('throws token_invalid for wrong purpose or missing claims', async () => {
    const token = await sign({ sub: 'user_1', jti: 'jti', purpose: 'magic_link' })
    await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })

  it('throws token_invalid for malformed email_hash', async () => {
    const token = await sign({
      sub: 'user_1',
      jti: 'jti',
      purpose: 'email_verification',
      email_hash: 'not-a-hash',
    })
    await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })

  it('throws token_invalid for an unsupported signed intent', async () => {
    const token = await sign({
      sub: 'user_1',
      jti: 'jti',
      purpose: 'email_verification',
      email_hash: 'a'.repeat(64),
      intent: 'admin',
    })
    await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })
})

describe('verifyEmailVerifyJwt classical and cross-type rejection', () => {
  const claims = {
    sub: 'user_1',
    jti: 'jti_abc',
    purpose: 'email_verification',
    email_hash: 'a'.repeat(64),
  }

  it('rejects a genuine ES256 token naming the classical or the PQ kid', async () => {
    const pqKid = TENANT.pqSigningKeys?.[0]?.kid
    for (const kid of [CLASSICAL_TEST_KID, pqKid]) {
      const token = await signClassicalTestJwt(signedClaims(claims), {
        kid,
        typ: 'xid-link+jwt',
      })
      await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
        code: 'token_invalid',
      })
    }
  })

  it('rejects an ML-DSA-65 token of another type or Tenant', async () => {
    for (const typ of ['at+jwt', 'JWT']) {
      const token = await signPqTestJwt(TENANT, KEK, signedClaims(claims), typ)
      await expect(verifyEmailVerifyJwt(TENANT, token)).rejects.toMatchObject({
        code: 'token_invalid',
      })
    }
    const otherTenant = await sign({ ...claims, tenant_id: 't_other' })
    await expect(verifyEmailVerifyJwt(TENANT, otherTenant)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })
})
describe('consumeEmailVerifyToken', () => {
  it('marks token consumed and returns userId on first use', async () => {
    const update = vi.fn().mockResolvedValue(undefined)
    const findOne = vi.fn().mockResolvedValue({
      userId: 'user_1',
      purpose: 'email_verification',
      consumedAt: null,
      expiresAt: new Date(Date.now() + 60000),
    })
    const db = { verificationTokens: { findOne, update } }
    await expect(
      consumeEmailVerifyToken(db as ReturnType<typeof createTenantDb>, 'jti_1'),
    ).resolves.toBe('user_1')
    expect(update).toHaveBeenCalled()
  })

  it('rejects already consumed or expired tokens', async () => {
    const dbConsumed = {
      verificationTokens: {
        findOne: vi.fn().mockResolvedValue({
          userId: 'user_1',
          purpose: 'email_verification',
          consumedAt: new Date(),
          expiresAt: new Date(Date.now() + 60000),
        }),
        update: vi.fn(),
      },
    }
    await expect(
      consumeEmailVerifyToken(dbConsumed as ReturnType<typeof createTenantDb>, 'jti_1'),
    ).rejects.toMatchObject({ code: 'token_invalid' })

    const dbExpired = {
      verificationTokens: {
        findOne: vi.fn().mockResolvedValue({
          userId: 'user_1',
          purpose: 'email_verification',
          consumedAt: null,
          expiresAt: new Date(Date.now() - 1000),
        }),
        update: vi.fn(),
      },
    }
    await expect(
      consumeEmailVerifyToken(dbExpired as ReturnType<typeof createTenantDb>, 'jti_1'),
    ).rejects.toMatchObject({ code: 'token_expired' })
  })
})

describe('issueEmailVerification', () => {
  function issueEnv() {
    const hardDelete = vi.fn(async () => undefined)
    const insert = vi.fn(async () => undefined)
    vi.mocked(createTenantDb).mockReturnValue({
      verificationTokens: { hardDelete, insert },
    } as unknown as ReturnType<typeof createTenantDb>)
    const emailSend = vi.fn(async () => undefined)
    const env = {
      KEK,
      DB: {},
      EMAIL_QUEUE: { send: emailSend },
      AUDIT_QUEUE: { send: vi.fn(async () => undefined) },
    } as unknown as Env
    return { env, emailSend, insert }
  }

  it('queues a fragment link whose ML-DSA-65 token verifies for the exact Email', async () => {
    const actual = await vi.importActual<typeof import('@xid-kit/crypto')>('@xid-kit/crypto')
    vi.mocked(sha256Hex).mockImplementation(actual.sha256Hex)
    const { env, emailSend, insert } = issueEnv()
    await issueEmailVerification({
      env,
      tenant: TENANT,
      userId: 'user_1',
      email: 'Ada@Example.com',
      locale: 'en',
    })
    const message = emailSend.mock.calls[0]?.[0] as { payload: { link: string; token: string } }
    const link = new URL(message.payload.link)
    const token = new URLSearchParams(link.hash.slice(1)).get('token') ?? ''
    expect(link.pathname).toBe('/verify-email')
    expect(link.search).toBe('')
    expect(token).toBe(message.payload.token)
    expect(token.length).toBeGreaterThan(4412)
    const verified = await verifyEmailVerifyJwt(TENANT, token)
    expect(verified).toMatchObject({
      userId: 'user_1',
      emailHash: await actual.sha256Hex('ada@example.com'),
    })
    expect(insert).toHaveBeenCalledWith(
      expect.objectContaining({ tokenHash: await actual.sha256Hex(verified.jti) }),
    )
    vi.mocked(sha256Hex).mockResolvedValue('hash_jti')
  })

  it('stores and queues nothing without an active ML-DSA-65 key', async () => {
    const { env, emailSend, insert } = issueEnv()
    const noActive = {
      ...TENANT,
      pqSigningKeys: TENANT.pqSigningKeys?.map((key) => ({ ...key, status: 'retiring' as const })),
    } as TenantVar
    await expect(
      issueEmailVerification({
        env,
        tenant: noActive,
        userId: 'user_1',
        email: 'ada@example.com',
        locale: 'en',
      }),
    ).rejects.toMatchObject({ code: 'temporarily_unavailable' })
    expect(insert).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()
  })
})
