import { base64UrlDecode, generateTenantSigningKey } from '@xid-kit/crypto'
import { describe, expect, it } from 'vitest'
import { signSet, CAEP_SESSION_REVOKED, RISC_ACCOUNT_CREDENTIAL_CHANGE } from '../set'
import { buildTestTenant } from './fixtures/tenant'

function decodePart(token: string, index: number): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(base64UrlDecode(token.split('.')[index]!)))
}

async function mlDsaPair(): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey({ name: 'ML-DSA-65' }, false, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
}

async function verifies(token: string, publicKey: CryptoKey): Promise<boolean> {
  const [h, p, s] = token.split('.')
  return crypto.subtle.verify(
    { name: 'ML-DSA-65' },
    publicKey,
    base64UrlDecode(s!),
    new TextEncoder().encode(`${h}.${p}`),
  )
}

describe('signSet', () => {
  it('signs a security event token with the ML-DSA-65 signer only', async () => {
    const { ctx } = await buildTestTenant({ issuer: 'https://issuer.test' })
    const pair = await mlDsaPair()
    const token = await signSet({
      ctx,
      signer: { kid: 'pq_set', privateKey: pair.privateKey },
      eventType: RISC_ACCOUNT_CREDENTIAL_CHANGE,
      subject: { subject: { format: 'opaque', id: 'user_1' } },
      audience: 'https://rp.example/ssf',
      now: 1_700_000_100,
      ttlSec: 120,
    })
    expect(decodePart(token, 0)).toEqual({ alg: 'ML-DSA-65', kid: 'pq_set', typ: 'secevent+jwt' })
    const payload = decodePart(token, 1)
    expect(payload).toMatchObject({
      iss: 'https://issuer.test',
      aud: 'https://rp.example/ssf',
      iat: 1_700_000_100,
      exp: 1_700_000_220,
      events: { [RISC_ACCOUNT_CREDENTIAL_CHANGE]: { subject: { format: 'opaque', id: 'user_1' } } },
    })
    expect(payload['jti']).toBeTypeOf('string')
    expect(await verifies(token, pair.publicKey)).toBe(true)
  })

  it('ignores the classical TenantContext key and refuses a classical signer', async () => {
    const { ctx, signingKey } = await buildTestTenant()
    const pair = await mlDsaPair()
    const token = await signSet({
      ctx,
      signer: { kid: 'pq_set', privateKey: pair.privateKey },
      eventType: CAEP_SESSION_REVOKED,
      subject: { subject: { format: 'opaque', id: 'sess_1' } },
      audience: 'https://rp.example/ssf',
    })
    expect(decodePart(token, 0)['kid']).not.toBe(ctx.signingKeys.activeKid)

    const es256 = await generateTenantSigningKey({
      kid: 'es',
      kekRaw: crypto.getRandomValues(new Uint8Array(32)),
      kekVersion: 1,
      alg: 'ES256',
      status: 'active',
    })
    for (const privateKey of [signingKey, es256.signingKey]) {
      await expect(
        signSet({
          ctx,
          signer: { kid: 'es', privateKey },
          eventType: CAEP_SESSION_REVOKED,
          subject: {},
          audience: 'https://rp.example/ssf',
        }),
      ).rejects.toThrow()
    }
  })
})
