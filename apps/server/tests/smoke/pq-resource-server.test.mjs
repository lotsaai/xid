import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  clientCredentialsRequest,
  fetchDiscovery,
  fetchLocal,
  issuerEndpoint,
  jsonResponse,
  postJson,
  sqlString,
} from './harness/local-oauth-http.mjs'
import { pqD1Fixture, startPqVerifier } from './harness/pq-resource-fixture.mjs'

const issuer = process.env.XID_L3_BASE_URL
const audience = 'https://pq-resource.example.test'
const otherAudience = 'https://other-pq-resource.example.test'
const scope = 'resource:read'
const alg = 'ML-DSA-65'
const otherOrg = 'org_pq_smoke_other'

const DAY_MS = 24 * 60 * 60 * 1000
// SIGNING_KEY_OVERLAP_MS: the longest signed token (24 h) + 60 s clock tolerance + 1 s + JWKS TTL (1 h).
const SIGNING_KEY_OVERLAP_MS = (86400 + 60 + 1 + 3600) * 1000
const JWKS_CACHE_TTL_MS = 3600 * 1000

function b64url(value) {
  return Buffer.from(value).toString('base64url')
}

// Attacker input, not an issuer: a P-256 JWT that copies valid claims and names a real kid.
async function forgeClassical(token) {
  const [header, claims] = jwtParts(token)
  const { privateKey } = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  )
  const input = `${b64url(JSON.stringify({ alg: 'ES256', kid: header.kid, typ: 'at+jwt' }))}.${b64url(
    JSON.stringify(claims),
  )}`
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(input),
  )
  return `${input}.${b64url(new Uint8Array(signature))}`
}

function jwtParts(token) {
  const parts = token.split('.')
  expect(parts.length).toBe(3)
  return parts
    .slice(0, 2)
    .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')))
}

describe('XID ML-DSA-65 client credentials, issuer rotation and standalone resource verifier', () => {
  let fixture
  let shared
  let bootstrap
  let client
  let tokenEndpoint
  let jwksEndpoint
  let introspectionEndpoint
  let revocationEndpoint
  let introspector
  let verifier
  let cookie

  beforeAll(async () => {
    fixture = await pqD1Fixture()
    bootstrap = await jsonResponse(
      `${issuer}/admin/bootstrap`,
      201,
      postJson({
        instanceName: 'XID PQ Resource Smoke',
        primaryDomain: 'localhost',
        mode: 'single_tenant',
        adminEmail: 'admin@localhost.test',
      }),
    )
    const { tenantId, instanceId } = bootstrap
    const now = Date.now()
    const tenant = sqlString(tenantId)
    shared = await import('./harness/smoke-l3-shared.mjs')
    const { adminEmail, adminPassword, hashPassword, passwordReuseTag } = shared
    const [admin] = await fixture.d1(
      `SELECT users.id AS user_id, organizations.private_metadata AS private_metadata
         FROM users JOIN user_emails ON user_emails.user_id = users.id
         JOIN organizations ON organizations.id = users.tenant_id
        WHERE user_emails.email = ${sqlString(adminEmail)} LIMIT 1;`,
      'load bootstrap admin',
    )
    const policy = JSON.parse(admin.private_metadata || '{}')
    policy.hostedAuth = {
      ...(policy.hostedAuth ?? {}),
      identifierMode: 'email',
      password: { enabled: true, allowLogin: true, allowUserCreation: false },
    }
    const pepper = process.env.XID_SMOKE_PEPPER
    const password = await hashPassword(adminPassword, pepper)
    const reuseTag = await passwordReuseTag(adminPassword, pepper)
    // Column defaults only: no tenant, client or resource algorithm setting is written.
    await fixture.d1(
      `UPDATE organizations SET private_metadata = ${sqlString(JSON.stringify(policy))}, updated_at = ${now}
         WHERE id = ${tenant};
       INSERT INTO passwords (id, tenant_id, user_id, hash, algo, pepper_version, reuse_tag, breached, created_at, updated_at)
       VALUES ('pw_pq_resource', ${tenant}, ${sqlString(admin.user_id)}, ${sqlString(password.hash)},
               ${sqlString(password.algo)}, ${password.pepperVersion}, ${sqlString(reuseTag)}, 0, ${now}, ${now});
       INSERT INTO organizations (id, tenant_id, instance_id, slug, name, created_at, updated_at)
       VALUES (${sqlString(otherOrg)}, ${sqlString(otherOrg)}, ${sqlString(instanceId)},
               'pq-smoke-other', 'Other PQ smoke tenant', ${now}, ${now});
       INSERT INTO resource_servers (id, tenant_id, name, audience, scopes, access_token_format, created_at, updated_at)
       VALUES ('rs_pq_smoke', ${tenant}, 'PQ smoke API', ${sqlString(audience)},
               ${sqlString(JSON.stringify([scope]))}, 'jwt', ${now}, ${now}),
              ('rs_pq_smoke_other', ${sqlString(otherOrg)}, 'Other tenant API', ${sqlString(otherAudience)},
               ${sqlString(JSON.stringify([scope]))}, 'jwt', ${now}, ${now});`,
      'seed synthetic Instance Manager password and resource audiences in separate tenants',
    )
    cookie = await shared.login()
    const metadata = await fetchDiscovery(issuer)
    tokenEndpoint = issuerEndpoint(issuer, metadata.token_endpoint)
    jwksEndpoint = issuerEndpoint(issuer, metadata.jwks_uri)
    introspectionEndpoint = issuerEndpoint(issuer, metadata.introspection_endpoint)
    revocationEndpoint = issuerEndpoint(issuer, metadata.revocation_endpoint)
    const register = (name) =>
      jsonResponse(
        issuerEndpoint(issuer, metadata.registration_endpoint),
        201,
        postJson({
          client_name: name,
          token_endpoint_auth_method: 'client_secret_basic',
          grant_types: ['client_credentials'],
          response_types: [],
          scope: `${scope} profile`,
        }),
      )
    client = await register('PQ Resource Smoke M2M')
    introspector = await register('PQ Resource Smoke Introspector')
    await fixture.d1(
      `UPDATE applications SET first_party = 1, updated_at = ${now}
         WHERE tenant_id = ${tenant} AND client_id = ${sqlString(introspector.client_id)};`,
      'trust the local introspection client',
    )
    verifier = await startPqVerifier({
      issuer,
      audience,
      scope,
      clientId: client.client_id,
      tenantId,
      orgId: tenantId,
    })
  })

  afterAll(async () => {
    await verifier?.close()
  })

  async function requestToken(params, status = 200) {
    const response = await fetchLocal(
      tokenEndpoint,
      clientCredentialsRequest(
        client,
        Object.fromEntries(
          Object.entries({ scope, resource: audience, ...params }).filter(
            ([, v]) => v !== undefined,
          ),
        ),
      ),
    )
    const diagnostic =
      response.status === 503
        ? 'POST /token returned 503; check issuer PQ key state and native workerd ML-DSA-65 support'
        : 'POST /token'
    expect(response.status, diagnostic).toBe(status)
    const body = await response.json()
    if (status !== 200) return body
    expect(body.token_type).toBe('Bearer')
    expect(body).not.toHaveProperty('refresh_token')
    expect(body).not.toHaveProperty('id_token')
    expect(typeof body.access_token === 'string' && body.access_token.length > 0).toBe(true)
    return body.access_token
  }

  function resourceUrl(orgId = bootstrap.tenantId, origin = verifier.origin) {
    return `${origin}/v1/orgs/${encodeURIComponent(orgId)}/resource`
  }

  function bearer(token) {
    return { headers: { authorization: `Bearer ${token}` } }
  }

  async function expectAuthorized(token) {
    expect(await jsonResponse(resourceUrl(), 200, bearer(token))).toEqual({
      client_id: client.client_id,
      org_id: bootstrap.tenantId,
    })
  }

  function expectPqToken(token, kid, grantedScope = scope) {
    const [header, claims] = jwtParts(token)
    expect(header).toMatchObject({ alg, kid, typ: 'at+jwt' })
    expect(claims).toMatchObject({
      iss: issuer,
      aud: audience,
      client_id: client.client_id,
      sub: client.client_id,
      tenant_id: bootstrap.tenantId,
      scope: grantedScope,
    })
  }

  function basicPost(credentials, params) {
    return {
      method: 'POST',
      headers: {
        authorization: `Basic ${Buffer.from(
          `${credentials.client_id}:${credentials.client_secret}`,
        ).toString('base64')}`,
      },
      body: new URLSearchParams(params),
    }
  }

  function introspect(token) {
    return jsonResponse(introspectionEndpoint, 200, basicPost(introspector, { token }))
  }

  async function management(path, method = 'GET') {
    const response = await fetchLocal(`${issuer}/v1/platform/signing-keys${path}`, {
      method,
      headers: { cookie },
    })
    return { status: response.status, body: await response.json() }
  }

  async function jwksKids() {
    const document = await jsonResponse(jwksEndpoint, 200)
    for (const key of document.keys) expect(key).toMatchObject({ kty: 'AKP', alg })
    return document.keys.map(({ kid }) => kid)
  }

  async function signingRows() {
    return fixture.d1(
      `SELECT kid, alg, status, retire_after FROM instance_signing_keys
        WHERE instance_id = ${sqlString(bootstrap.instanceId)} ORDER BY created_at;`,
      'read issuer signing keys',
    )
  }

  async function runDailyCron() {
    const response = await fetchLocal(
      `${issuer}/cdn-cgi/handler/scheduled?cron=${encodeURIComponent('0 2 * * *')}`,
    )
    expect(response.status, 'trigger the daily cron').toBe(200)
  }

  it('rejects a forged ES256 token that names the active kid and copies valid claims', async () => {
    const genuine = await requestToken()
    expectPqToken(genuine, bootstrap.kid)
    const forged = await forgeClassical(genuine)

    expect(await jsonResponse(resourceUrl(), 401, bearer(forged))).toEqual({
      error: 'invalid_token',
    })
    expect(await introspect(forged)).toEqual({ active: false })
  })

  it('accepts a PQ token for the registered resource and rejects other audiences or no token', async () => {
    const token = await requestToken()
    expectPqToken(token, bootstrap.kid)
    await expectAuthorized(token)

    // Without RFC 8707 resource the token is for the client, not this resource server.
    const clientToken = await requestToken({ resource: undefined })
    expect(jwtParts(clientToken)[1].aud).not.toBe(audience)
    expect(await jsonResponse(resourceUrl(), 401, bearer(clientToken))).toEqual({
      error: 'invalid_token',
    })
    const missing = await fetchLocal(resourceUrl())
    expect(missing.status).toBe(401)
  })

  it('rejects a valid PQ token without the required scope', async () => {
    const token = await requestToken({ scope: 'profile' })
    expectPqToken(token, bootstrap.kid, 'profile')

    const result = await jsonResponse(resourceUrl(), 403, bearer(token))

    expect(result).toEqual({ error: 'insufficient_scope' })
  })

  it('rejects a token request for a resource registered only in another tenant', async () => {
    const result = await requestToken({ resource: otherAudience }, 400)

    expect(result.error).toBe('invalid_target')
    expect(result).not.toHaveProperty('access_token')
  })

  it('rejects a valid PQ token under a different tenant policy even with a matching org binding', async () => {
    const token = await requestToken()
    expectPqToken(token, bootstrap.kid)
    const otherVerifier = await startPqVerifier({
      issuer,
      audience,
      scope,
      clientId: client.client_id,
      tenantId: otherOrg,
      orgId: bootstrap.tenantId,
    })

    try {
      const result = await jsonResponse(
        resourceUrl(bootstrap.tenantId, otherVerifier.origin),
        403,
        bearer(token),
      )

      expect(result).toEqual({ error: 'forbidden' })
    } finally {
      await otherVerifier.close()
    }
  })

  it('rejects a valid PQ token at an org outside its client binding', async () => {
    const token = await requestToken()
    expectPqToken(token, bootstrap.kid)

    const result = await jsonResponse(resourceUrl(otherOrg), 403, bearer(token))

    expect(result).toEqual({ error: 'forbidden' })
  })

  it('reflects owner revocation online while the offline verifier still accepts the token', async () => {
    const revoke = async (token) => {
      const response = await fetchLocal(
        revocationEndpoint,
        basicPost(client, { token, token_type_hint: 'access_token' }),
      )
      expect(response.status, 'POST /revoke').toBe(200)
    }
    const token = await requestToken()
    expectPqToken(token, bootstrap.kid)
    const [, claims] = jwtParts(token)

    expect(await introspect(token)).toMatchObject({
      active: true,
      iss: issuer,
      client_id: client.client_id,
      sub: client.client_id,
      jti: claims.jti,
      exp: claims.exp,
    })
    await revoke(token)
    expect(await introspect(token)).toEqual({ active: false })
    await revoke(token)
    expect(await introspect(token)).toEqual({ active: false })
    expect(claims.exp * 1000).toBeGreaterThan(Date.now())

    // Offline verification never sees the denylist: the revoked token keeps working until exp.
    await expectAuthorized(token)
  })

  it('rotates the issuer through the management API and cron as ML-DSA-65 only', async () => {
    const original = await requestToken()
    expectPqToken(original, bootstrap.kid)
    await expectAuthorized(original)
    const initial = await management('')
    expect(initial.status).toBe(200)
    expect(initial.body.data).toEqual([
      expect.objectContaining({ kid: bootstrap.kid, alg, status: 'active' }),
    ])

    // A classical row left in storage is never listed, published, activated or signed with.
    const { publicKey } = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )
    const classicalJwk = { ...(await crypto.subtle.exportKey('jwk', publicKey)), kid: 'ec_smoke' }
    const now = Date.now()
    await fixture.d1(
      `INSERT INTO instance_signing_keys (id, instance_id, kid, alg, public_key_jwk, private_key_iv,
          private_key_ciphertext, private_key_tag, kek_version, status, activated_at, retire_after,
          created_at, updated_at)
       VALUES ('sk_ec_smoke', ${sqlString(bootstrap.instanceId)}, 'ec_smoke', 'ES256',
          ${sqlString(JSON.stringify(classicalJwk))}, X'00', X'00', X'00', 1, 'next', NULL, NULL,
          ${now - DAY_MS}, ${now - DAY_MS});`,
      'seed a stale classical next row',
    )
    expect((await management('/ec_smoke/activate', 'POST')).status).toBe(404)
    expect(await jwksKids()).toEqual([bootstrap.kid])

    // Step 1: publish next. Only one next key may exist.
    const published = await management('', 'POST')
    expect(published.status).toBe(201)
    const next = published.body.data.find(({ status }) => status === 'next')
    expect(next).toMatchObject({ alg, activatableAt: next.createdAt + JWKS_CACHE_TTL_MS })
    expect(next.kid).toMatch(/^pq_/)
    expect((await management('', 'POST')).status).toBe(409)
    expect((await jwksKids()).sort()).toEqual([bootstrap.kid, next.kid].sort())
    expectPqToken(await requestToken(), bootstrap.kid)

    // Step 2: activation waits one JWKS cache TTL; the fixture ages the row instead of sleeping.
    expect((await management(`/${next.kid}/activate`, 'POST')).status).toBe(409)
    await fixture.d1(
      `UPDATE instance_signing_keys SET created_at = ${now - JWKS_CACHE_TTL_MS - 1000}
         WHERE kid = ${sqlString(next.kid)};`,
      'age the next key past the JWKS cache TTL',
    )

    // Step 3: explicit activation; the previous key overlaps for every signed token lifetime.
    const before = Date.now()
    const activated = await management(`/${next.kid}/activate`, 'POST')
    expect(activated.status).toBe(200)
    expect(activated.body.data).toEqual([
      expect.objectContaining({ kid: next.kid, status: 'active' }),
      expect.objectContaining({ kid: bootstrap.kid, status: 'retiring' }),
    ])
    const retiring = activated.body.data[1]
    expect(retiring.retireAfter).toBeGreaterThanOrEqual(before + SIGNING_KEY_OVERLAP_MS)
    expect(retiring.retireAfter).toBeLessThanOrEqual(Date.now() + SIGNING_KEY_OVERLAP_MS)

    const rotated = await requestToken()
    expectPqToken(rotated, next.kid)
    // Offline: the warm verifier accepts both kids without a restart. Online: both introspect active.
    await expectAuthorized(rotated)
    await expectAuthorized(original)
    expect(await introspect(original)).toMatchObject({ active: true })
    expect(await introspect(rotated)).toMatchObject({ active: true })

    // The cron publishes a PQ next key for an active key older than 90 days, retires every classical
    // row, and retires the old key only after its overlap.
    await fixture.d1(
      `UPDATE instance_signing_keys SET activated_at = ${Date.now() - 91 * DAY_MS}
         WHERE kid = ${sqlString(next.kid)};`,
      'age the active key past the rotation window',
    )
    await runDailyCron()
    let rows = await signingRows()
    expect(rows.find(({ kid }) => kid === 'ec_smoke')).toMatchObject({ status: 'retired' })
    expect(rows.find(({ kid }) => kid === bootstrap.kid)).toMatchObject({ status: 'retiring' })
    const cronNext = rows.filter(({ status }) => status === 'next')
    expect(cronNext).toEqual([expect.objectContaining({ alg })])
    expect(rows.filter(({ alg: rowAlg }) => rowAlg !== alg).map(({ kid }) => kid)).toEqual([
      'ec_smoke',
    ])
    expect((await jwksKids()).sort()).toEqual([bootstrap.kid, next.kid, cronNext[0].kid].sort())

    // Step 4: once the overlap has passed, the cron retires the old key.
    await fixture.d1(
      `UPDATE instance_signing_keys SET retire_after = ${Date.now() - 1000}
         WHERE kid = ${sqlString(bootstrap.kid)};`,
      'end the overlap window',
    )
    await runDailyCron()
    rows = await signingRows()
    expect(rows.find(({ kid }) => kid === bootstrap.kid)).toMatchObject({ status: 'retired' })
    expect((await jwksKids()).sort()).toEqual([next.kid, cronNext[0].kid].sort())
    expect((await management('')).body.data.map(({ kid }) => kid)).not.toContain(bootstrap.kid)

    // Online status sees the retirement at once; a verifier with a cold cache rejects the old kid.
    expect(await introspect(original)).toEqual({ active: false })
    expect(await introspect(rotated)).toMatchObject({ active: true })
    const cold = await startPqVerifier({
      issuer,
      audience,
      scope,
      clientId: client.client_id,
      tenantId: bootstrap.tenantId,
      orgId: bootstrap.tenantId,
    })
    try {
      const url = resourceUrl(bootstrap.tenantId, cold.origin)
      expect(await jsonResponse(url, 401, bearer(original))).toEqual({ error: 'invalid_token' })
      expect(await jsonResponse(url, 200, bearer(rotated))).toEqual({
        client_id: client.client_id,
        org_id: bootstrap.tenantId,
      })
    } finally {
      await cold.close()
    }
  })
})
