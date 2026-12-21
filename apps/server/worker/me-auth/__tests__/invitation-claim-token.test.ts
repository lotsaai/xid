// Invitation Email claim tokens on real keys: the active ML-DSA-65 key signs, the claim link
// round-trips through its fragment, and a genuine ES256 token signed by the classical key still
// stored for the instance is rejected whichever kid it names.

import type { JwtClaims } from '@xid-kit/crypto'
import { sha256Hex } from '@xid-kit/crypto'
import { beforeAll, describe, expect, it } from 'vitest'
import type { TenantVar } from '../../lib/types'
import {
  buildTestTenant,
  signClassicalTestJwt,
  signPqTestJwt,
  verifyPqJwt,
} from '../../oidc/__tests__/helpers'
import {
  INVITATION_EMAIL_CLAIM_PURPOSE,
  signInvitationEmailClaim,
  verifyInvitationEmailClaimJwt,
} from '../invitation-claim-token'

let tenant: TenantVar
let kekB64: string

beforeAll(async () => {
  const built = await buildTestTenant()
  tenant = { ...built.ctx, hostedAuthOrigin: 'https://acme.xid.dev' } as TenantVar
  kekB64 = built.kekB64
})

function claims(overrides: Record<string, unknown> = {}): JwtClaims {
  const now = Math.floor(Date.now() / 1000)
  return {
    iss: tenant.issuer,
    sub: 'inv_1',
    jti: 'jti_1',
    iat: now,
    exp: now + 900,
    purpose: INVITATION_EMAIL_CLAIM_PURPOSE,
    tenant_id: tenant.tenantId,
    email_hash: 'a'.repeat(64),
    ...overrides,
  }
}

describe('invitation Email claim token', () => {
  it('signs with the active ML-DSA-65 key and round-trips through the claim link fragment', async () => {
    const signed = await signInvitationEmailClaim({
      env: { KEK: kekB64 } as Env,
      tenant,
      invitationId: 'inv_1',
      normalizedEmail: 'ada@example.com',
    })
    const verified = await verifyPqJwt(tenant, signed.token)
    expect(verified?.header).toEqual({
      alg: 'ML-DSA-65',
      kid: tenant.pqSigningKeys?.[0]?.kid,
      typ: 'xid-link+jwt',
    })

    const link = new URL(signed.verifyUrl)
    expect(link.pathname).toBe('/accept-invitation')
    expect(link.search).toBe('')
    const token = new URLSearchParams(link.hash.slice(1)).get('claim_token') ?? ''
    expect(token).toBe(signed.token)
    expect(token.length).toBeGreaterThan(4412)

    const claim = await verifyInvitationEmailClaimJwt(tenant, token)
    expect(claim).toEqual({
      invitationId: 'inv_1',
      jti: expect.any(String),
      emailHash: await sha256Hex('ada@example.com'),
    })
    expect(signed.tokenHash).toBe(await sha256Hex(claim.jti))
  })

  it('rejects a genuine ES256 claim naming the classical or the PQ kid', async () => {
    for (const kid of [tenant.signingKeys.activeKid, tenant.pqSigningKeys?.[0]?.kid]) {
      const token = await signClassicalTestJwt(tenant, kekB64, claims(), {
        kid,
        typ: 'xid-link+jwt',
      })
      await expect(verifyInvitationEmailClaimJwt(tenant, token)).rejects.toMatchObject({
        code: 'token_invalid',
      })
    }
  })

  it('rejects another type, purpose or Tenant and reports a genuine expired claim', async () => {
    const invalid = [
      await signPqTestJwt(tenant, kekB64, claims(), 'JWT'),
      await signPqTestJwt(tenant, kekB64, claims(), 'at+jwt'),
      await signPqTestJwt(tenant, kekB64, claims({ purpose: 'magic_link' }), 'xid-link+jwt'),
      await signPqTestJwt(tenant, kekB64, claims({ tenant_id: 't_other' }), 'xid-link+jwt'),
    ]
    for (const token of invalid) {
      await expect(verifyInvitationEmailClaimJwt(tenant, token)).rejects.toMatchObject({
        code: 'token_invalid',
      })
    }
    const now = Math.floor(Date.now() / 1000)
    const expired = await signPqTestJwt(
      tenant,
      kekB64,
      claims({ iat: now - 1000, exp: now - 61 }),
      'xid-link+jwt',
    )
    await expect(verifyInvitationEmailClaimJwt(tenant, expired)).rejects.toMatchObject({
      code: 'token_expired',
    })
  })

  it('signs nothing without an active ML-DSA-65 key', async () => {
    const noActive = {
      ...tenant,
      pqSigningKeys: tenant.pqSigningKeys?.map((key) => ({ ...key, status: 'retiring' as const })),
    } as TenantVar
    await expect(
      signInvitationEmailClaim({
        env: { KEK: kekB64 } as Env,
        tenant: noActive,
        invitationId: 'inv_1',
        normalizedEmail: 'ada@example.com',
      }),
    ).rejects.toMatchObject({ code: 'temporarily_unavailable' })
  })
})
