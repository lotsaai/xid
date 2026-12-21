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
const firstKid = 'pq_smoke_active'
const nextKid = 'pq_smoke_next'
const otherOrg = 'org_pq_smoke_other'

function jwtParts(token) {
  const parts = token.split('.')
  expect(parts.length).toBe(3)
  return parts
    .slice(0, 2)
    .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')))
}

describe('XID PQ client credentials and standalone resource verifier', () => {
  let fixture
  let bootstrap
  let client
  let tokenEndpoint
  let jwksEndpoint
  let verifier
  let classicalToken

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
    await fixture.d1(
      `INSERT INTO organizations (id, tenant_id, instance_id, slug, name, created_at, updated_at)
       VALUES (${sqlString(otherOrg)}, ${sqlString(otherOrg)}, ${sqlString(instanceId)},
               'pq-smoke-other', 'Other PQ smoke tenant', ${now}, ${now});
       INSERT INTO resource_servers (id, tenant_id, name, audience, scopes, access_token_format, signing_alg, created_at, updated_at)
       VALUES ('rs_pq_smoke', ${tenant}, 'PQ smoke API', ${sqlString(audience)},
               ${sqlString(JSON.stringify([scope]))}, 'jwt', 'ES256', ${now}, ${now}),
              ('rs_pq_smoke_other', ${sqlString(otherOrg)}, 'Other tenant API', ${sqlString(otherAudience)},
               ${sqlString(JSON.stringify([scope]))}, 'jwt', '${alg}', ${now}, ${now});`,
      'seed local resource audiences in separate tenants',
    )
    const metadata = await fetchDiscovery(issuer)
    tokenEndpoint = issuerEndpoint(issuer, metadata.token_endpoint)
    jwksEndpoint = issuerEndpoint(issuer, metadata.jwks_uri)
    client = await jsonResponse(
      issuerEndpoint(issuer, metadata.registration_endpoint),
      201,
      postJson({
        client_name: 'PQ Resource Smoke M2M',
        token_endpoint_auth_method: 'client_secret_basic',
        grant_types: ['client_credentials'],
        response_types: [],
        scope: `${scope} profile`,
      }),
    )
    classicalToken = await requestToken()
    await fixture.d1(
      `INSERT INTO org_policies (id, tenant_id, org_id, token_policy, created_at, updated_at)
       VALUES ('org_policy_pq_smoke', ${tenant}, ${tenant}, '{"mlDsaClientCredentials":true}', ${now}, ${now})
       ON CONFLICT(org_id) DO UPDATE SET
         token_policy = json_set(COALESCE(org_policies.token_policy, '{}'), '$.mlDsaClientCredentials', json('true')),
         updated_at = excluded.updated_at
       WHERE org_policies.tenant_id = excluded.tenant_id;
       UPDATE applications SET access_token_signing_alg = '${alg}', updated_at = ${now}
         WHERE tenant_id = ${tenant} AND client_id = ${sqlString(client.client_id)};
       UPDATE resource_servers SET signing_alg = '${alg}', updated_at = ${now}
         WHERE tenant_id = ${tenant} AND audience = ${sqlString(audience)};`,
      'opt in tenant, client, and resource to PQ access tokens',
    )
    await fixture.insertKey(instanceId, firstKid, 'active')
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
      clientCredentialsRequest(client, { scope, resource: audience, ...params }),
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

  it('rejects a genuine ES256 token for the same client, audience, and scope', async () => {
    const [header, claims] = jwtParts(classicalToken)
    expect(header).toMatchObject({ alg: 'ES256', kid: bootstrap.kid })
    expect(claims).toMatchObject({ iss: issuer, aud: audience, client_id: client.client_id, scope })

    const result = await jsonResponse(resourceUrl(), 401, bearer(classicalToken))

    expect(result).toEqual({ error: 'invalid_token' })
  })

  it('rejects a valid PQ token without the required scope', async () => {
    const token = await requestToken({ scope: 'profile' })
    expectPqToken(token, firstKid, 'profile')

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
    expectPqToken(token, firstKid)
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
    expectPqToken(token, firstKid)

    const result = await jsonResponse(resourceUrl(otherOrg), 403, bearer(token))

    expect(result).toEqual({ error: 'forbidden' })
  })

  it('reflects owner revocation online while the offline verifier still accepts the token', async () => {
    const metadata = await fetchDiscovery(issuer)
    const introspectionEndpoint = issuerEndpoint(issuer, metadata.introspection_endpoint)
    const revocationEndpoint = issuerEndpoint(issuer, metadata.revocation_endpoint)
    const introspector = await jsonResponse(
      issuerEndpoint(issuer, metadata.registration_endpoint),
      201,
      postJson({
        client_name: 'PQ Resource Smoke Introspector',
        token_endpoint_auth_method: 'client_secret_basic',
        grant_types: ['client_credentials'],
        response_types: [],
        scope,
      }),
    )
    await fixture.d1(
      `UPDATE applications SET first_party = 1, updated_at = ${Date.now()}
         WHERE tenant_id = ${sqlString(bootstrap.tenantId)}
           AND client_id = ${sqlString(introspector.client_id)};`,
      'trust the local introspection client',
    )
    const basicPost = (credentials, params) => ({
      method: 'POST',
      headers: {
        authorization: `Basic ${Buffer.from(
          `${credentials.client_id}:${credentials.client_secret}`,
        ).toString('base64')}`,
      },
      body: new URLSearchParams(params),
    })
    const introspect = (token) =>
      jsonResponse(introspectionEndpoint, 200, basicPost(introspector, { token }))
    const revoke = async (token) => {
      const response = await fetchLocal(
        revocationEndpoint,
        basicPost(client, { token, token_type_hint: 'access_token' }),
      )
      expect(response.status, 'POST /revoke').toBe(200)
    }
    const token = await requestToken()
    expectPqToken(token, firstKid)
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

  it('accepts both PQ kids across rotation without restarting the warm verifier', async () => {
    const original = await requestToken()
    expectPqToken(original, firstKid)
    await expectAuthorized(original)
    const initial = await jsonResponse(jwksEndpoint, 200)
    expect(initial.keys.map(({ kid }) => kid)).not.toContain(nextKid)

    await fixture.insertKey(bootstrap.instanceId, nextKid, 'next')
    const published = await jsonResponse(jwksEndpoint, 200)
    expect(published.keys).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ kid: bootstrap.kid, alg: 'ES256', kty: 'EC' }),
        expect.objectContaining({ kid: firstKid, alg, kty: 'AKP' }),
        expect.objectContaining({ kid: nextKid, alg, kty: 'AKP' }),
      ]),
    )
    await fixture.rotate(bootstrap.instanceId, firstKid, nextKid)
    const rotated = await requestToken()
    expectPqToken(rotated, nextKid)

    await expectAuthorized(rotated)
    await expectAuthorized(original)
  })
})
