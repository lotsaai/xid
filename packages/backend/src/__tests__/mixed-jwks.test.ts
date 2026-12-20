import { describe, expect, it } from 'vitest'

import {
  generateMlDsaSigningKey,
  loadMlDsaSigningKey,
  mlDsaPublicJwk,
  signMlDsaJwt,
  verifyJwt,
} from '@xid-kit/crypto'
import type { Jwks } from '@xid-kit/crypto'

import { JwksCache, toVerifyKeySet } from '../jwks'
import { verifyToken } from '../verify-token'
import { makeEs256Key, mintToken } from './test-keys'

// The XID /jwks publishes classical keys first and appends ML-DSA-65 keys as RFC 9964 AKP JWKs.
// This classical SDK must keep verifying ES256 against that mixed set and must never accept a
// token signed by a key it ignored.

const NOW = 1_700_000_000
const ISSUER = 'https://acme.xid.dev'
const KEK = crypto.getRandomValues(new Uint8Array(32))

const payload = {
  iss: ISSUER,
  sub: 'client_abc',
  aud: 'https://api.example',
  client_id: 'client_abc',
  scope: 'read',
  jti: 'jti_1',
  iat: NOW - 5,
  exp: NOW + 60,
}

async function mixedJwks() {
  const es256 = await makeEs256Key('kid_es256')
  const generated = await generateMlDsaSigningKey({ kid: 'pq_1', kekRaw: KEK, kekVersion: 1 })
  if (!generated.ok) throw new Error('test runtime must support ML-DSA-65')
  const jwks = { keys: [es256.publicJwk, mlDsaPublicJwk(generated.value)] } as unknown as Jwks
  return { es256, pq: generated.value, jwks }
}

describe('mixed classical and ML-DSA-65 JWKS', () => {
  it('verifies an ES256 token with verifyToken against the mixed JWKS', async () => {
    const { es256, jwks } = await mixedJwks()
    const token = await mintToken(es256, payload)

    const result = await verifyToken(token, { jwtKey: jwks, issuer: ISSUER, now: NOW })

    expect(result).toMatchObject({ ok: true, value: { sub: 'client_abc' } })
  })

  it('JwksCache imports only the classical key from a fetched mixed JWKS', async () => {
    const { es256, jwks } = await mixedJwks()
    const cache = new JwksCache({
      jwksUri: `${ISSUER}/jwks`,
      fetchFn: async () => Response.json(jwks),
    })

    const set = await cache.getKeys(NOW)
    const verified = await verifyJwt(await mintToken(es256, payload), set, {
      now: NOW,
      expectedIssuer: ISSUER,
    })

    expect(set.keys.map((key) => key.kid)).toEqual(['kid_es256'])
    expect(verified.ok).toBe(true)
  })

  it('rejects an ML-DSA-65 token whose kid names the ignored AKP key', async () => {
    const { jwks, pq } = await mixedJwks()
    const loaded = await loadMlDsaSigningKey(pq.encryptedPrivateKey, KEK)
    if (!loaded.ok) throw new Error('test runtime must support ML-DSA-65')
    const token = await signMlDsaJwt({ kid: 'pq_1', typ: 'at+jwt', payload }, loaded.value)

    const result = await verifyToken(token, { jwtKey: jwks, issuer: ISSUER, now: NOW })

    expect(result.ok).toBe(false)
  })

  it('keeps existing validations: wrong issuer and a foreign ES256 key still fail', async () => {
    const { es256, jwks } = await mixedJwks()
    const foreign = await makeEs256Key('kid_es256')

    const wrongIssuer = await verifyToken(
      await mintToken(es256, { ...payload, iss: 'https://x' }),
      {
        jwtKey: jwks,
        issuer: ISSUER,
        now: NOW,
      },
    )
    const forged = await verifyToken(await mintToken(foreign, payload), {
      jwtKey: jwks,
      issuer: ISSUER,
      now: NOW,
    })

    expect(wrongIssuer.ok).toBe(false)
    expect(forged.ok).toBe(false)
  })

  it('ignores a JWK whose kty does not match its classical alg', async () => {
    const { es256 } = await mixedJwks()
    const mislabeled = { keys: [{ ...es256.publicJwk, alg: 'RS256' }] } as unknown as Jwks

    expect((await toVerifyKeySet(mislabeled)).keys).toEqual([])
  })

  it('still rejects an explicitly passed single unsupported JWK', async () => {
    const { pq } = await mixedJwks()

    await expect(toVerifyKeySet(mlDsaPublicJwk(pq) as never)).rejects.toThrow()
  })
})
