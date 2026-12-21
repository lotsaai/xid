import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { execFile } from 'node:child_process'
import { generateKeyPairSync, sign } from 'node:crypto'
import { once } from 'node:events'
import { createServer, request } from 'node:http'
import { performance } from 'node:perf_hooks'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { createResourceServer, readConfig } from './server.mjs'

const run = promisify(execFile)
const audience = 'https://resource.example'
const scope = 'resource:read'
const orgPath = '/v1/orgs/org-a/resource'
const probePath = fileURLToPath(new URL('./probe.mjs', import.meta.url))
const probeSecret = 'probe: secret'

function probeEnv(env, resourceUrl) {
  return {
    ...process.env,
    ...env,
    XID_PROBE_CLIENT_ID: 'client-a',
    XID_PROBE_CLIENT_SECRET: probeSecret,
    XID_PROBE_RESOURCE_URL: resourceUrl,
    XID_PROBE_WRONG_ORG: 'org-b',
  }
}

// Freezes the monotonic clock the key cache reads; it moves only when a test advances it.
function clock(t) {
  let now = performance.now()
  t.mock.method(performance, 'now', () => now)
  return (ms) => {
    now += ms
  }
}

function signingKey(kid, alg = 'ML-DSA-65') {
  const { publicKey, privateKey } =
    alg === 'ES256'
      ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
      : generateKeyPairSync('ml-dsa-65')
  return { jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg, use: 'sig' }, privateKey }
}

async function listen(t, server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(
    () =>
      new Promise((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      ),
  )
  return `http://127.0.0.1:${server.address().port}`
}

async function fixture(t) {
  const advance = clock(t)
  const a = signingKey('a')
  const es = signingKey('es', 'ES256')
  const upstream = {
    keys: [es.jwk, a.jwk],
    discoveries: 0,
    jwksRequests: 0,
    status: 200,
    metadata: {},
    grants: [],
    issue: () => mint(a),
  }
  const issuer = await listen(
    t,
    createServer((req, res) => {
      res.setHeader('content-type', 'application/json')
      if (req.url === '/.well-known/openid-configuration') {
        upstream.discoveries++
        res.end(
          JSON.stringify({
            issuer,
            jwks_uri: `${issuer}/keys`,
            token_endpoint: `${issuer}/token`,
            ...upstream.metadata,
          }),
        )
      } else if (req.url === '/keys') {
        upstream.jwksRequests++
        res.writeHead(upstream.status)
        res.end(JSON.stringify({ keys: upstream.keys }))
      } else if (req.url === '/token' && req.method === 'POST') {
        let body = ''
        req
          .setEncoding('utf8')
          .on('data', (chunk) => {
            body += chunk
          })
          .on('end', () => {
            upstream.grants.push({ authorization: req.headers.authorization, body })
            res.end(JSON.stringify({ access_token: upstream.issue(), token_type: 'Bearer' }))
          })
      } else {
        res.writeHead(404).end()
      }
    }),
  )
  const env = {
    XID_ISSUER: issuer,
    XID_TENANT_ID: 'tenant-a',
    XID_ALLOW_LOOPBACK_HTTP: '1',
    XID_AUDIENCE: audience,
    XID_SCOPE: scope,
    XID_CLIENT_ORGS: JSON.stringify([['client-a', 'org-a']]),
  }
  const base = await listen(t, createResourceServer(readConfig(env)))

  function mint(key, claims = {}, header = {}) {
    const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const now = Math.floor(Date.now() / 1000)
    const input = `${encode({ typ: 'at+jwt', kid: key.jwk.kid, alg: key.jwk.alg, ...header })}.${encode(
      {
        iss: issuer,
        aud: audience,
        iat: now - 1,
        exp: now + 600,
        sub: 'client-a',
        client_id: 'client-a',
        tenant_id: env.XID_TENANT_ID,
        scope,
        jti: 'fixture-jti',
        ...claims,
      },
    )}`
    const classic = key.jwk.alg === 'ES256'
    const signature = sign(classic ? 'sha256' : null, Buffer.from(input), {
      key: key.privateKey,
      dsaEncoding: 'ieee-p1363',
    })
    return `${input}.${signature.toString('base64url')}`
  }

  function call(token, path = orgPath, extra = []) {
    const headers = ['Host', new URL(base).host, ...extra]
    if (token !== undefined) headers.push('Authorization', `Bearer ${token}`)
    return new Promise((resolve, reject) => {
      const req = request(base + path, { headers }, (res) => {
        let body = ''
        res
          .setEncoding('utf8')
          .on('data', (chunk) => {
            body += chunk
          })
          .on('error', reject)
          .on('end', () => {
            resolve({
              status: res.statusCode,
              headers: res.headers,
              body: body ? JSON.parse(body) : null,
            })
          })
      })
      req.on('error', reject).end()
    })
  }
  return { a, es, upstream, mint, call, base, env, advance }
}

test('real API validates signature, OAuth claims, and explicit client-to-org binding', async (t) => {
  const { a, es, upstream, mint, call } = await fixture(t)
  const good = mint(a, { aud: ['https://other.example', audience], scope: `unrelated ${scope}` })
  const first = await call(good)
  assert.equal(first.status, 200)
  assert.deepEqual(first.body, { org_id: 'org-a', client_id: 'client-a' })
  assert.equal(first.headers['cache-control'], 'no-store')
  assert.equal((await call()).headers['www-authenticate'], 'Bearer')
  assert.equal((await call(good, '/v1/orgs/org-b/resource')).status, 403)
  for (const claims of [
    { org_id: 'org-b' },
    { active_org_id: 'org-b' },
    { org: { id: 'org-b' } },
  ]) {
    assert.equal((await call(mint(a, claims), '/v1/orgs/org-b/resource')).status, 403)
    assert.equal((await call(mint(a, claims))).status, 403)
  }
  assert.equal((await call(mint(a, { tenant_id: 'tenant-b', org_id: 'org-a' }))).status, 403)
  assert.equal((await call(mint(a, { active_org_id: null, org_id: 'org-a' }))).status, 200)
  assert.equal(
    (await call(mint(a, { client_id: 'client-b', sub: 'client-b', org_id: 'org-a' }))).status,
    403,
  )
  for (const value of [undefined, 'resource:read-all', 'Resource:read']) {
    const missing = await call(mint(a, { scope: value }))
    assert.equal(missing.status, 403)
    assert.equal(missing.headers['www-authenticate'], 'Bearer error="insufficient_scope"')
  }
  for (const claims of [
    { aud: undefined },
    { aud: 'https://other.example' },
    { exp: undefined },
    { exp: 1 },
    { exp: '99999999999' },
    { iss: 'https://other.example' },
    { tenant_id: undefined },
    { client_id: undefined },
    { sub: 'end-user' },
    { iat: undefined },
    { jti: undefined },
    { nbf: 99999999999 },
    { cnf: { jkt: 'sender-bound-key' } },
    { cnf: { 'x5t#S256': 'client-certificate-thumbprint' } },
    { cnf: null },
    { scope: `${scope} \n` },
  ])
    assert.equal((await call(mint(a, claims))).status, 401, JSON.stringify(claims))
  for (const h of [
    { typ: 'JWT' },
    { kid: undefined },
    { alg: 'none' },
    { jku: 'https://other.example' },
    { crit: ['extension'] },
  ]) {
    assert.equal((await call(mint(a, {}, h))).status, 401, JSON.stringify(h))
  }
  assert.equal((await call(mint(es))).status, 401)
  assert.equal((await call(mint(signingKey('a')))).status, 401)
  assert.equal(upstream.jwksRequests, 1, 'known kid failures and ES256 do not refresh')
})

test('structurally invalid tokens get 401 without issuer contact, even during an outage', async (t) => {
  const { a, upstream, mint, call } = await fixture(t)
  upstream.status = 503
  const good = mint(a)
  const [encodedHeader, , encodedSignature] = good.split('.')
  const withPayload = (bytes) =>
    `${encodedHeader}.${Buffer.from(bytes).toString('base64url')}.${encodedSignature}`
  for (const token of [
    withPayload('not json'),
    withPayload('[]'),
    withPayload(JSON.stringify({ sub: 'client-a' })),
    `${good}.extra`,
    good.slice(0, good.lastIndexOf('.')),
    `${good.slice(0, -1)}`,
    mint(a, {}, { typ: 'JWT' }),
    mint(a, { tenant_id: undefined }),
    mint(a, { exp: '99999999999' }),
    mint(a, { cnf: { jkt: 'sender-bound-key' } }),
    mint(a, { cnf: { 'x5t#S256': 'client-certificate-thumbprint' } }),
  ]) {
    assert.equal((await call(token)).status, 401)
  }
  assert.equal(upstream.discoveries, 0, 'no key lookup for malformed payloads')
  assert.equal((await call(good)).status, 503, 'well-formed tokens still need the issuer')
  assert.equal(upstream.discoveries, 1)
})

test('key cache expires, fails closed during an outage, and recovers without sleeping', async (t) => {
  const { a, upstream, mint, call, advance } = await fixture(t)
  const token = mint(a)
  assert.equal((await call(token)).status, 200)
  advance(59_000)
  assert.equal((await call(token)).status, 200)
  assert.equal(upstream.jwksRequests, 1, 'warm snapshot serves a known kid')

  upstream.status = 503
  advance(1_001)
  assert.equal((await call(token)).status, 503, 'expired snapshot is not served during an outage')
  advance(1_900)
  assert.equal((await call(token)).status, 503)
  assert.equal(upstream.jwksRequests, 2, 'failure retries are throttled')

  upstream.status = 200
  advance(200)
  assert.equal((await call(token)).status, 200, 'recovers once the retry window passes')
  assert.equal(upstream.jwksRequests, 3)

  upstream.keys = [signingKey('b').jwk]
  assert.equal((await call(token)).status, 200, 'warm snapshot keeps the removed key until expiry')
  advance(60_001)
  assert.equal((await call(token)).status, 401, 'removed key stops verifying after expiry')
  assert.equal(upstream.jwksRequests, 4)
})

test('warm key rotation coalesces misses, preserves overlap, and replaces the snapshot', async (t) => {
  const { a, upstream, mint, call, advance } = await fixture(t)
  const b = signingKey('b')
  const c = signingKey('c')
  const old = mint(a)
  assert.equal((await call(old)).status, 200)
  assert.ok(!upstream.keys.some((key) => key.kid === 'b'), 'new key absent from warm snapshot')
  assert.equal(upstream.jwksRequests, 1)
  upstream.keys = [a.jwk, b.jwk]
  const fresh = mint(b)
  const results = await Promise.all(Array.from({ length: 8 }, () => call(fresh)))
  assert.deepEqual(
    results.map(({ status }) => status),
    Array(8).fill(200),
  )
  assert.equal(upstream.jwksRequests, 2)
  assert.equal((await call(old)).status, 200)

  upstream.keys = [b.jwk, c.jwk]
  const next = mint(c)
  assert.equal((await call(next)).status, 401, 'warm misses are throttled')
  assert.equal(upstream.jwksRequests, 2)
  advance(2_001)
  assert.equal((await call(next)).status, 200)
  assert.equal((await call(old)).status, 401, 'removed key no longer verifies')
  assert.equal((await call(fresh)).status, 200)
  assert.equal(upstream.jwksRequests, 3)
  assert.equal(upstream.discoveries, 3)
})

test('bad discovery or JWKS fails closed', async (t) => {
  for (const [name, change, requests] of [
    [
      'issuer mismatch',
      (f) => {
        f.upstream.metadata.issuer = 'https://unexpected.example'
      },
      0,
    ],
    [
      'cross-origin JWKS',
      (f) => {
        f.upstream.metadata.jwks_uri = `${f.base}/jwks`
      },
      0,
    ],
    [
      'outage',
      (f) => {
        f.upstream.status = 503
      },
      1,
    ],
    [
      'duplicate kid',
      (f) => {
        f.upstream.keys.push(f.a.jwk)
      },
      1,
    ],
    [
      'private JWK',
      (f) => {
        f.upstream.keys = [{ ...f.a.jwk, priv: 'no-private-material-expected' }]
      },
      1,
    ],
    [
      'malformed public JWK',
      (f) => {
        f.upstream.keys = [{ ...f.a.jwk, pub: 'AA' }]
      },
      1,
    ],
  ])
    await t.test(name, async (sub) => {
      const f = await fixture(sub)
      change(f)
      const token = f.mint(f.a)
      assert.equal((await f.call(token)).status, 503)
      assert.equal((await f.call(token)).status, 503)
      assert.equal(f.upstream.jwksRequests, requests, 'failures are throttled')
    })
})

test('HTTP header limits accept PQ JWTs, reject duplicate Authorization, and return 431 above budget', async (t) => {
  const { a, mint, call } = await fixture(t)
  const token = mint(a)
  const fieldBytes = Buffer.byteLength(`Bearer ${token}`)
  assert.ok(fieldBytes > 4096 && fieldBytes < 8192)
  assert.equal((await call(token)).status, 200)
  assert.equal((await call(token, orgPath, ['Authorization', `Bearer ${token}`])).status, 401)
  assert.equal((await call(mint(a, { padding: 'x'.repeat(4000) }))).status, 431)
  assert.equal((await call(token, orgPath, ['X-Padding', 'x'.repeat(13 * 1024)])).status, 431)
  t.diagnostic(
    `JWT ${token.length} B; Authorization value ${fieldBytes} B; HTTP/1.1 field line ${fieldBytes + 17} B`,
  )
})

test('staging probe runs over real HTTP and reports byte counts without printing credentials', async (t) => {
  const { upstream, base, env } = await fixture(t)
  const { stdout } = await run(process.execPath, [probePath], {
    env: probeEnv(env, base + orgPath),
  })
  const metrics = JSON.parse(stdout)
  assert.deepEqual(Object.keys(metrics), [
    'kid',
    'jwtBytes',
    'authorizationValueBytes',
    'authorizationLineBytes',
    'correctOrgStatus',
    'wrongOrgStatus',
  ])
  assert.equal(metrics.kid, 'a')
  assert.equal(metrics.correctOrgStatus, 200)
  assert.equal(metrics.wrongOrgStatus, 403)
  assert.equal(metrics.authorizationValueBytes, metrics.jwtBytes + 7)
  assert.deepEqual(upstream.grants, [
    {
      authorization: `Basic ${Buffer.from('client-a:probe%3A+secret').toString('base64')}`,
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        resource: audience,
        scope,
      }).toString(),
    },
  ])
})

test('probe refuses to forward a token that is not a compact ML-DSA-65 access JWT', async (t) => {
  const { a, es, upstream, mint, env } = await fixture(t)
  let resourceRequests = 0
  // Accepts any token, so only the probe's own structure check can fail.
  const permissive = await listen(
    t,
    createServer((req, res) => {
      resourceRequests++
      const bound = req.url === orgPath
      res.writeHead(bound ? 200 : 403, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify(bound ? { org_id: 'org-a', client_id: 'client-a' } : { error: 'forbidden' }),
      )
    }),
  )
  const probeOptions = { env: probeEnv(env, permissive + orgPath) }
  upstream.issue = () => mint(a)
  assert.equal(JSON.parse((await run(process.execPath, [probePath], probeOptions)).stdout).kid, 'a')
  assert.equal(resourceRequests, 2)

  const good = mint(a)
  const [encodedHeader, encodedPayload, encodedSignature] = good.split('.')
  const encode = (value) => Buffer.from(value).toString('base64url')
  const swap = (index, segment) => good.split('.').with(index, segment).join('.')
  // A segment whose length leaves unused bits; setting one keeps the bytes but breaks canonical form.
  const sloppy = Array.from(
    { length: 3 },
    (_, n) => mint(a, { padding: 'x'.repeat(n) }).split('.')[1],
  ).find((segment) => segment.length % 4 !== 0)
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
  const nonCanonical = sloppy.slice(0, -1) + alphabet[alphabet.indexOf(sloppy.at(-1)) | 1]
  for (const [name, token] of [
    ['ES256', mint(es)],
    ['wrong typ', mint(a, {}, { typ: 'JWT' })],
    ['no kid', mint(a, {}, { kid: undefined })],
    ['extra header member', mint(a, {}, { jku: 'https://other.example' })],
    ['two segments', `${encodedHeader}.${encodedPayload}`],
    ['four segments', `${good}.extra`],
    ['empty signature', `${encodedHeader}.${encodedPayload}.`],
    ['short signature', good.slice(0, -4)],
    ['padded signature', `${good}==`],
    ['standard base64 signature', swap(2, `+/${encodedSignature.slice(2)}`)],
    ['non-canonical payload', swap(1, nonCanonical)],
    ['payload not JSON', swap(1, encode('not json'))],
    ['payload JSON array', swap(1, encode('[]'))],
    ['payload JSON string', swap(1, encode('"claims"'))],
    ['payload JSON null', swap(1, encode('null'))],
    ['header not JSON', swap(0, encode('{'))],
  ]) {
    upstream.issue = () => token
    await assert.rejects(run(process.execPath, [probePath], probeOptions), (error) => {
      assert.equal(error.code, 1, name)
      assert.equal(error.stdout, '', name)
      const output = `${error.stdout}${error.stderr}`
      for (const secret of [token, encodedSignature, probeSecret, 'probe%3A+secret']) {
        assert.ok(!output.includes(secret), name)
      }
      return true
    })
  }
  assert.equal(resourceRequests, 2, 'malformed tokens never reach the resource')
})
