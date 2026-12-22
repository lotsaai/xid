/// <reference types="node" />
import { createServer } from 'node:http'
import { expect, it } from 'vitest'
import {
  makeMlDsaKey,
  mintClassicalToken,
  mintToken,
} from '../../../core/src/__tests__/xid-jwt-fixture'
import { JwksCache, parseJwks } from '../jwks'
import { verifyToken } from '../verify-token'

const NOW = 1_700_000_000
const issuer = 'https://issuer.example'
const audience = 'api.example'
const options = { issuer, audience, now: NOW }
const claims = {
  iss: issuer,
  sub: 'client_abc',
  aud: audience,
  client_id: 'client_abc',
  tenant_id: 'tenant_1',
  scope: 'read',
  jti: 'jti_1',
  iat: NOW - 5,
  nbf: NOW - 5,
  exp: NOW + 60,
}

it('rejects genuine ES256 and ES384 JWTs even with their public keys in mixed JWKS', async () => {
  const [pq, es256, es384] = await Promise.all([
    makeMlDsaKey('pq'),
    mintClassicalToken('ES256', claims, 'at+jwt'),
    mintClassicalToken('ES384', claims, 'at+jwt'),
  ])
  const sets = [
    [pq.publicJwk, es256.publicJwk, es384.publicJwk],
    [es256.publicJwk, pq.publicJwk, es384.publicJwk],
    [es256.publicJwk, es384.publicJwk, pq.publicJwk],
  ]
  const pqToken = await mintToken(pq, claims)
  for (const keys of sets) {
    const cache = new JwksCache({
      jwksUri: `${issuer}/jwks`,
      fetchFn: async () => Response.json({ keys }),
    })
    expect((await cache.getKeys()).keys).toEqual([pq.publicJwk])
    for (const jwtKey of [cache, parseJwks({ keys })]) {
      expect(await verifyToken(pqToken, { ...options, jwtKey })).toEqual({
        ok: true,
        value: claims,
      })
      for (const token of [es256.token, es384.token]) {
        expect(await verifyToken(token, { ...options, jwtKey })).toEqual({
          ok: false,
          error: 'unsupported_alg',
        })
      }
    }
  }
})

it('rejects invalid AKP key type, duplicate kids, missing public data, and private fields', async () => {
  const { publicJwk } = await makeMlDsaKey('pq')
  for (const keys of [
    [{ ...publicJwk, kty: 'EC' }],
    [{ ...publicJwk, pub: '' }],
    [{ ...publicJwk, priv: 'must-not-be-accepted' }],
    [{ ...publicJwk, d: 'must-not-be-accepted' }],
    [{ ...publicJwk, key_ops: ['sign'] }],
    [publicJwk, publicJwk],
    [],
  ])
    expect(() => parseJwks({ keys })).toThrow()
})

it('refreshes an unknown kid on warm loopback JWKS and fails closed after expiration', async () => {
  const [first, second] = await Promise.all([makeMlDsaKey('first'), makeMlDsaKey('second')])
  let keys = [first.publicJwk]
  let fail = false
  let fetched = 0
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json')
    if (req.url === '/.well-known/openid-configuration') {
      res.end(JSON.stringify({ issuer, jwks_uri: `${issuer}/jwks` }))
    } else if (req.url === '/jwks') {
      fetched++
      res.statusCode = fail ? 503 : 200
      res.end(JSON.stringify({ keys }))
    } else {
      res.writeHead(404).end()
    }
  })
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve)
  })
  try {
    const loopback = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    const jwtKey = new JwksCache({
      issuer,
      ttlSec: 60,
      fetchFn: async (input, init) => {
        const url = new URL(String(input))
        expect(url.origin).toBe(issuer)
        expect(init?.redirect).toBe('error')
        const response = await fetch(`${loopback}${url.pathname}`, init)
        return new Response(response.body, { status: response.status, headers: response.headers })
      },
    })
    const wall = Date.now() / 1000
    const older = await mintToken(first, claims)
    const newer = await mintToken(second, claims)
    expect((await verifyToken(older, { ...options, jwtKey })).ok).toBe(true)
    expect(fetched).toBe(1)
    keys = [second.publicJwk, first.publicJwk]
    expect((await verifyToken(newer, { ...options, jwtKey })).ok).toBe(true)
    expect(fetched).toBe(2)
    expect((await verifyToken(older, { ...options, jwtKey })).ok).toBe(true)
    const unknown = await mintToken(second, claims, 'at+jwt', { kid: 'unknown' })
    expect(await verifyToken(unknown, { ...options, jwtKey })).toEqual({
      ok: false,
      error: 'unknown_kid',
    })
    expect(fetched).toBe(2)
    fail = true
    await expect(jwtKey.getKeys(wall + 70)).rejects.toMatchObject({ code: 'jwks_fetch_failed' })
    await expect(jwtKey.getKeys(wall + 71)).rejects.toMatchObject({ code: 'jwks_fetch_failed' })
    expect(fetched).toBe(3)
    fail = false
    keys = [second.publicJwk]
    expect((await jwtKey.getKeys(wall + 80)).keys).toEqual(keys)
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()))
    })
  }
})

it.each([
  { issuer: 'https://foreign.example', jwks_uri: `${issuer}/jwks` },
  { issuer, jwks_uri: 'https://foreign.example/jwks' },
  { issuer, jwks_uri: 'http://issuer.example/jwks' },
])('does not use untrusted discovery %j', async (document) => {
  const calls: string[] = []
  const cache = new JwksCache({
    issuer,
    fetchFn: async (input) => {
      calls.push(String(input))
      return Response.json(document)
    },
  })
  await expect(cache.getKeys()).rejects.toMatchObject({ code: 'jwks_fetch_failed' })
  expect(calls).toEqual([`${issuer}/.well-known/openid-configuration`])
})
