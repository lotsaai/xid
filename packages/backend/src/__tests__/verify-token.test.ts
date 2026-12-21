import { beforeAll, describe, expect, it, vi } from 'vitest'
import { makeMlDsaKey, mintToken, type TestKey } from '../../../core/src/__tests__/xid-jwt-fixture'
import { AppError } from '../errors'
import { verifyToken } from '../verify-token'

const NOW = 1_700_000_000
const ISSUER = 'https://acme.xid.dev'
const AUDIENCE = 'client_abc'
const options = { issuer: ISSUER, audience: AUDIENCE, now: NOW }
const claims = {
  iss: ISSUER,
  sub: 'user_123',
  aud: AUDIENCE,
  azp: AUDIENCE,
  sid: 'sess_xyz',
  exp: NOW + 60,
  iat: NOW - 5,
  nbf: NOW - 5,
  jti: 'jti_1',
  scope: 'openid',
  client_id: AUDIENCE,
  tenant_id: 'tenant_1',
}
let key: TestKey
beforeAll(async () => {
  key = await makeMlDsaKey('kid_1')
})

describe('verifyToken', () => {
  it.each(['at+jwt', 'application/at+jwt'])(
    'verifies native ML-DSA-65 %s across rotating keys',
    async (typ) => {
      const old = await makeMlDsaKey('old')
      const token = await mintToken(key, claims, typ)
      const result = await verifyToken(token, {
        ...options,
        jwtKey: { keys: [old.publicJwk, key.publicJwk] },
        authorizedParties: [AUDIENCE],
      })
      expect(result).toEqual({ ok: true, value: claims })
    },
  )

  it.each([
    [{ exp: NOW - 120, iat: NOW - 180, nbf: NOW - 180 }, 'expired'],
    [{ nbf: NOW + 600, exp: NOW + 660 }, 'not_yet_valid'],
    [{ iat: NOW + 90, exp: NOW + 100 }, 'issued_in_future'],
    [{ exp: undefined }, 'invalid_claims'],
    [{ nbf: undefined }, 'invalid_claims'],
    [{ iat: '1700000000' }, 'invalid_claims'],
    [{ iss: 'https://foreign.example' }, 'issuer_mismatch'],
    [{ aud: 'other_client' }, 'audience_mismatch'],
    [{ aud: [AUDIENCE, 42] }, 'invalid_claims'],
    [{ azp: 'rogue_client' }, 'azp_mismatch'],
    [{ org_role: 'viewer' }, 'invalid_org_role'],
    [{ sid: 1 }, 'invalid_claims'],
    [{ sub: '' }, 'invalid_claims'],
    [{ jti: '' }, 'invalid_claims'],
    [{ tenant_id: undefined }, 'invalid_claims'],
  ])('rejects signed claim overrides %j: %s', async (overrides, error) => {
    const token = await mintToken(key, { ...claims, ...overrides })
    expect(
      await verifyToken(token, {
        ...options,
        jwtKey: key.publicJwk,
        authorizedParties: [AUDIENCE],
      }),
    ).toEqual({ ok: false, error })
  })

  it('requires configured issuer and audience, not the unverified token values', async () => {
    const token = await mintToken(key, claims)
    expect(await verifyToken(token, { ...options, jwtKey: key.publicJwk, issuer: '' })).toEqual({
      ok: false,
      error: 'issuer_mismatch',
    })
    expect(await verifyToken(token, { ...options, jwtKey: key.publicJwk, audience: '' })).toEqual({
      ok: false,
      error: 'audience_mismatch',
    })
  })

  it('keeps the authorized-party allowlist', async () => {
    expect(
      await verifyToken(await mintToken(key, claims), {
        ...options,
        jwtKey: key.publicJwk,
        authorizedParties: ['other'],
      }),
    ).toEqual({ ok: false, error: 'azp_mismatch' })
  })

  it('rejects type confusion, extra JWT headers, a bad signature, and a malformed token', async () => {
    const foreign = await makeMlDsaKey(key.kid)
    const tokens = [
      [await mintToken(key, claims, 'JWT'), 'typ_mismatch'],
      [await mintToken(key, claims, 'at+jwt', { jku: 'https://untrusted.example' }), 'malformed'],
      [await mintToken(foreign, claims), 'bad_signature'],
      ['not.a.jwt', 'malformed'],
    ]
    for (const [token, error] of tokens) {
      expect(await verifyToken(token!, { ...options, jwtKey: key.publicJwk })).toEqual({
        ok: false,
        error,
      })
    }
  })

  it('requires exact kid and a public key even when a CryptoKey is pinned', async () => {
    const token = await mintToken(key, claims)
    const jwtKey = { alg: 'ML-DSA-65', kid: key.kid, publicKey: key.publicKey } as const
    expect((await verifyToken(token, { ...options, jwtKey })).ok).toBe(true)
    expect(await verifyToken(token, { ...options, jwtKey: { ...jwtKey, kid: 'other' } })).toEqual({
      ok: false,
      error: 'unknown_kid',
    })
    expect(
      await verifyToken(token, { ...options, jwtKey: { ...jwtKey, publicKey: key.signingKey } }),
    ).toEqual({ ok: false, error: 'invalid_key' })
    expect(
      await verifyToken(token, { ...options, jwtKey: { keys: [key.publicJwk, key.publicJwk] } }),
    ).toEqual({ ok: false, error: 'invalid_key' })
  })

  it('fails closed when trust material or native verification is unavailable', async () => {
    const token = await mintToken(key, claims)
    await expect(
      verifyToken(token, { ...options, jwtKey: undefined as never }),
    ).rejects.toBeInstanceOf(AppError)
    const nativeImport = vi
      .spyOn(crypto.subtle, 'importKey')
      .mockRejectedValue(new DOMException('unsupported runtime', 'NotSupportedError'))
    try {
      expect(await verifyToken(token, { ...options, jwtKey: key.publicJwk })).toEqual({
        ok: false,
        error: 'verifier_unavailable',
      })
    } finally {
      nativeImport.mockRestore()
    }
  })
})
