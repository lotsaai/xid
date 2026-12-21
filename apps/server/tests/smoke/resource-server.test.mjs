import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { startEs256ResourceServer } from './harness/es256-resource-server.mjs'
import {
  clientCredentialsRequest,
  fetchDiscovery,
  fetchLocal,
  issuerEndpoint,
  jsonResponse,
  postJson,
  sqlString,
} from './harness/local-oauth-http.mjs'

const issuer = process.env.XID_L3_BASE_URL
const audience = 'https://resource.example.test'
const scope = 'resource:read'

describe('XID client credentials over HTTP', () => {
  let bootstrap
  let client
  let tokenEndpoint
  let resourceServer

  beforeAll(async () => {
    if (!issuer || !process.env.XID_SMOKE_PERSIST_PATH) {
      throw new Error('Run with pnpm --filter @xid-kit/server smoke:resource-server')
    }
    const { d1 } = await import('./harness/local-d1.mjs')
    bootstrap = await jsonResponse(
      `${issuer}/admin/bootstrap`,
      201,
      postJson({
        instanceName: 'XID Resource Smoke',
        primaryDomain: 'localhost',
        mode: 'single_tenant',
        adminEmail: 'admin@localhost.test',
      }),
    )
    expect(typeof bootstrap.tenantId).toBe('string')
    const now = Date.now()
    await d1(
      `INSERT INTO resource_servers (id, tenant_id, name, audience, scopes, access_token_format, signing_alg, created_at, updated_at)
       VALUES ('rs_es256_smoke', ${sqlString(bootstrap.tenantId)}, 'Smoke API', ${sqlString(audience)},
               ${sqlString(JSON.stringify([scope]))}, 'jwt', 'ES256', ${now}, ${now})`,
      'register local resource audience',
    )
    const metadata = await fetchDiscovery(issuer)
    expect(metadata.grant_types_supported).toContain('client_credentials')
    expect(metadata.id_token_signing_alg_values_supported).toContain('ES256')
    tokenEndpoint = issuerEndpoint(issuer, metadata.token_endpoint)
    client = await jsonResponse(
      issuerEndpoint(issuer, metadata.registration_endpoint),
      201,
      postJson({
        client_name: 'Resource Smoke M2M',
        token_endpoint_auth_method: 'client_secret_basic',
        grant_types: ['client_credentials'],
        response_types: [],
        scope: `${scope} profile`,
      }),
    )
    expect(typeof client.client_id).toBe('string')
    expect(typeof client.client_secret).toBe('string')
    resourceServer = await startEs256ResourceServer({ issuer, audience, scope })
  })

  afterAll(async () => {
    await resourceServer?.close()
  })

  async function requestToken(params) {
    const token = await jsonResponse(tokenEndpoint, 200, clientCredentialsRequest(client, params))
    expect(typeof token.access_token === 'string' && token.access_token.length > 0).toBe(true)
    return token
  }

  function callResource(token) {
    const headers = token ? { authorization: `Bearer ${token}` } : {}
    return fetchLocal(resourceServer.url, { headers })
  }

  it('accepts an ES256 access token issued for the registered resource', async () => {
    const token = await requestToken({ scope, resource: audience })

    const response = await callResource(token.access_token)

    expect(token.token_type).toBe('Bearer')
    expect(token.scope).toBe(scope)
    expect(token).not.toHaveProperty('refresh_token')
    expect(token).not.toHaveProperty('id_token')
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({
      client_id: client.client_id,
      tenant_id: bootstrap.tenantId,
      alg: 'ES256',
      kid: bootstrap.kid,
    })
  })

  it('rejects a genuine token issued for the client instead of the resource', async () => {
    const { access_token } = await requestToken({ scope })

    const response = await callResource(access_token)

    expect(response.status).toBe(401)
  })

  it('rejects a genuine resource token missing the required scope', async () => {
    const { access_token } = await requestToken({ scope: 'profile', resource: audience })

    const response = await callResource(access_token)

    expect(response.status).toBe(403)
  })

  it('rejects a request with no access token', async () => {
    const response = await callResource()

    expect(response.status).toBe(401)
  })
})
