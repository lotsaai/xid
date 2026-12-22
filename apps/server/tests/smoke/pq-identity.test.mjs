import { beforeAll, describe, expect, it } from 'vitest'
import { verifyXidJwt } from '../../../../packages/core/src/index.ts'
import { parseJwks, verifyToken } from '../../../../packages/backend/src/index.ts'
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
const alg = 'ML-DSA-65'
const redirectUri = 'https://rp.pq-identity.example.test/callback'
const audience = 'https://pq-identity-api.example.test'
const machineScope = 'resource:read'
const humanScope = 'openid profile email offline_access'

function jwtParts(token) {
  const parts = token.split('.')
  expect(parts.length).toBe(3)
  return parts
    .slice(0, 2)
    .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')))
}

function b64url(value) {
  return Buffer.from(value).toString('base64url')
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
}

// Attacker input, not an issuer: a P-256 JWT that copies valid claims and names a real kid.
async function forgeClassical(token, typ) {
  const [header, claims] = jwtParts(token)
  const { privateKey } = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  )
  const input = `${b64url(JSON.stringify({ alg: 'ES256', kid: header.kid, typ }))}.${b64url(
    JSON.stringify(claims),
  )}`
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(input),
  )
  return `${input}.${b64url(new Uint8Array(signature))}`
}

describe('XID fresh install issues and verifies only ML-DSA-65 identity JWTs', () => {
  let shared
  let bootstrap
  let metadata
  let cookie
  let human

  beforeAll(async () => {
    if (!issuer || !process.env.XID_SMOKE_PERSIST_PATH || !process.env.XID_SMOKE_PEPPER) {
      throw new Error(
        'Run with node apps/server/scripts/run-l2-l3-smoke.mjs tests/smoke/pq-identity.test.mjs',
      )
    }
    shared = await import('./harness/smoke-l3-shared.mjs')
    const { d1, adminEmail, adminPassword, hashPassword, passwordReuseTag, sqlJson } = shared
    bootstrap = await jsonResponse(
      `${issuer}/admin/bootstrap`,
      201,
      postJson({
        instanceName: 'XID PQ Identity Smoke',
        primaryDomain: 'localhost',
        mode: 'single_tenant',
        adminEmail,
      }),
    )
    const { tenantId } = bootstrap
    const [admin] = await d1(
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
      requireVerifiedEmail: true,
      password: {
        enabled: true,
        allowLogin: true,
        allowUserCreation: false,
        requireEmailVerification: true,
      },
    }
    const pepper = process.env.XID_SMOKE_PEPPER
    const password = await hashPassword(adminPassword, pepper)
    const reuseTag = await passwordReuseTag(adminPassword, pepper)
    const now = Date.now()
    const tenant = sqlString(tenantId)
    const user = sqlString(admin.user_id)
    // Column defaults only: no per-tenant, per-client or per-resource algorithm opt-in.
    await d1(
      `UPDATE organizations SET private_metadata = ${sqlString(JSON.stringify(policy))}, updated_at = ${now}
         WHERE id = ${tenant};
       INSERT INTO passwords (id, tenant_id, user_id, hash, algo, pepper_version, reuse_tag, breached, created_at, updated_at)
       VALUES ('pw_pq_identity', ${tenant}, ${user}, ${sqlString(password.hash)}, ${sqlString(password.algo)},
               ${password.pepperVersion}, ${sqlString(reuseTag)}, 0, ${now}, ${now});
       INSERT INTO resource_servers (id, tenant_id, name, audience, scopes, access_token_format, created_at, updated_at)
       VALUES ('rs_pq_identity', ${tenant}, 'PQ identity API', ${sqlString(audience)},
               ${sqlJson(['openid', 'profile', 'email', machineScope])}, 'jwt', ${now}, ${now});`,
      'seed synthetic password user and resource',
    )
    metadata = await fetchDiscovery(issuer)
    human = await jsonResponse(
      issuerEndpoint(issuer, metadata.registration_endpoint),
      201,
      postJson({
        client_name: 'PQ Identity Smoke RP',
        token_endpoint_auth_method: 'client_secret_basic',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [redirectUri],
        scope: humanScope,
      }),
    )
    await d1(
      `INSERT INTO oauth_consents (id, tenant_id, user_id, client_id, granted_scopes, created_at, updated_at)
       VALUES ('consent_pq_identity', ${tenant}, ${user}, ${sqlString(human.client_id)},
               ${sqlJson(humanScope.split(' '))}, ${now}, ${now});`,
      'record prior consent for the synthetic user',
    )
    cookie = await shared.login()
  })

  async function publicKeys() {
    return parseJwks(await jsonResponse(issuerEndpoint(issuer, metadata.jwks_uri), 200))
  }

  async function token(params) {
    const response = await fetchLocal(
      issuerEndpoint(issuer, metadata.token_endpoint),
      clientCredentialsRequest(human, params),
    )
    const body = await response.json()
    expect(response.status, `POST /token ${JSON.stringify(body)}`).toBe(200)
    return body
  }

  async function authorizeRedirect(params) {
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)))
    const state = b64url(crypto.getRandomValues(new Uint8Array(16)))
    const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)))
    const authorize = issuerEndpoint(issuer, metadata.authorization_endpoint)
    authorize.search = new URLSearchParams({
      response_type: 'code',
      client_id: human.client_id,
      redirect_uri: redirectUri,
      scope: humanScope,
      state,
      nonce,
      code_challenge: b64url(await sha256(verifier)),
      code_challenge_method: 'S256',
      resource: audience,
      ...params,
    }).toString()
    // fetchLocal forbids redirects; the 302 to the RP is read here and never followed.
    const response = await fetch(authorize, {
      headers: { cookie },
      redirect: 'manual',
      signal: AbortSignal.timeout(10000),
    })
    if (response.status !== 302) {
      expect.fail(
        `GET /authorize ${response.status} ${(await response.text()).replace(/<style[^]*?<\/style>|<[^>]+>/g, ' ')}`,
      )
    }
    const callback = new URL(response.headers.get('location'))
    expect(callback.origin + callback.pathname).toBe(redirectUri)
    return { callback, state, nonce, verifier }
  }

  // JARM: native ML-DSA-65 verification against the published AKP key named by kid.
  async function verifyAuthorizationResponse(jwt) {
    const [header, claims] = jwtParts(jwt)
    expect(header).toMatchObject({ alg, typ: 'oauth-authz-resp+jwt' })
    const document = await jsonResponse(issuerEndpoint(issuer, metadata.jwks_uri), 200)
    const jwk = document.keys.find(({ kid }) => kid === header.kid)
    expect(jwk).toMatchObject({ kty: 'AKP', alg })
    const key = await crypto.subtle.importKey('jwk', jwk, { name: alg }, false, ['verify'])
    const [h, p, signature] = jwt.split('.')
    const valid = await crypto.subtle.verify(
      { name: alg },
      key,
      Buffer.from(signature, 'base64url'),
      new TextEncoder().encode(`${h}.${p}`),
    )
    expect(valid).toBe(true)
    expect(claims).toMatchObject({ iss: issuer, aud: human.client_id })
    expect(claims.exp - Math.floor(Date.now() / 1000)).toBeLessThanOrEqual(600)
    return claims
  }

  async function authorizationCode() {
    const { callback, state, nonce, verifier } = await authorizeRedirect()
    expect(callback.searchParams.get('state')).toBe(state)
    const tokens = await token({
      grant_type: 'authorization_code',
      code: callback.searchParams.get('code'),
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource: audience,
    })
    return { nonce, tokens }
  }

  async function expectHumanTokens(tokens, nonce) {
    expect(tokens.token_type).toBe('Bearer')
    expect(jwtParts(tokens.id_token)[0]).toMatchObject({ alg, typ: 'JWT' })
    expect(jwtParts(tokens.access_token)[0]).toMatchObject({ alg, typ: 'at+jwt' })
    const keys = await publicKeys()
    const id = await verifyXidJwt(tokens.id_token, async () => keys, {
      kind: 'id',
      issuer,
      audience: human.client_id,
    })
    expect(id).toMatchObject({ ok: true })
    expect(id.value.sub).toEqual(expect.any(String))
    if (nonce !== undefined) expect(id.value.nonce).toBe(nonce)
    if (id.value.azp !== undefined) expect(id.value.azp).toBe(human.client_id)
    const access = await verifyToken(tokens.access_token, { jwtKey: keys, issuer, audience })
    expect(access).toMatchObject({ ok: true })
    expect(access.value).toMatchObject({ sub: id.value.sub, client_id: human.client_id })
    return { id: id.value, access: access.value }
  }

  it('bootstraps without provisioning any ECC signing key', async () => {
    const rows = await shared.d1(
      `SELECT kid, alg, status, public_key_jwk FROM instance_signing_keys
        WHERE instance_id = ${sqlString(bootstrap.instanceId)};`,
      'read provisioned signing keys',
    )
    expect(rows.map(({ alg: rowAlg }) => rowAlg)).toEqual(rows.map(() => alg))
    expect(rows.filter(({ status }) => status === 'active')).toHaveLength(1)
    for (const row of rows) expect(JSON.parse(row.public_key_jwk)).not.toHaveProperty('crv')
    if (bootstrap.kid !== undefined) expect(rows.map(({ kid }) => kid)).toContain(bootstrap.kid)
  })

  it('publishes only ML-DSA-65 issuer metadata and AKP public keys', async () => {
    expect(metadata.id_token_signing_alg_values_supported).toEqual([alg])
    for (const name of [
      'userinfo_signing_alg_values_supported',
      'introspection_signing_alg_values_supported',
      'authorization_signing_alg_values_supported',
    ]) {
      if (metadata[name] !== undefined) expect(metadata[name], name).toEqual([alg])
    }
    const document = await jsonResponse(issuerEndpoint(issuer, metadata.jwks_uri), 200)
    expect(document.keys.length).toBeGreaterThan(0)
    for (const key of document.keys) {
      expect(key).toMatchObject({ kty: 'AKP', alg })
      expect(key).not.toHaveProperty('d')
      expect(key).not.toHaveProperty('priv')
    }
  })

  it('issues SDK-verifiable ML-DSA-65 ID and access tokens for a human authorization code', async () => {
    const { nonce, tokens } = await authorizationCode()
    expect(typeof tokens.refresh_token).toBe('string')
    await expectHumanTokens(tokens, nonce)
  })

  it('reissues SDK-verifiable ML-DSA-65 tokens on refresh rotation', async () => {
    const { nonce, tokens } = await authorizationCode()
    const first = await expectHumanTokens(tokens, nonce)
    const refreshed = await token({
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
      resource: audience,
    })
    expect(typeof refreshed.refresh_token).toBe('string')
    expect(refreshed.refresh_token).not.toBe(tokens.refresh_token)
    expect(typeof refreshed.id_token).toBe('string')
    const second = await expectHumanTokens(refreshed)
    expect(second.id.sub).toBe(first.id.sub)
    expect(second.access.jti).not.toBe(first.access.jti)
  })

  it('rejects classical JWTs that reuse the issuer kid and valid claims', async () => {
    const { tokens } = await authorizationCode()
    const keys = await publicKeys()
    const forgedId = await forgeClassical(tokens.id_token, 'JWT')
    const forgedAccess = await forgeClassical(tokens.access_token, 'at+jwt')

    expect(
      await verifyXidJwt(forgedId, async () => keys, {
        kind: 'id',
        issuer,
        audience: human.client_id,
      }),
    ).toEqual({ ok: false, error: 'unsupported_alg' })
    expect(await verifyToken(forgedAccess, { jwtKey: keys, issuer, audience })).toEqual({
      ok: false,
      error: 'unsupported_alg',
    })
    const userinfo = await fetchLocal(issuerEndpoint(issuer, metadata.userinfo_endpoint), {
      headers: { authorization: `Bearer ${forgedAccess}` },
    })
    expect(userinfo.status).toBe(401)
  })

  it('issues SDK-verifiable ML-DSA-65 machine access tokens without opt-ins', async () => {
    const client = await jsonResponse(
      issuerEndpoint(issuer, metadata.registration_endpoint),
      201,
      postJson({
        client_name: 'PQ Identity Smoke M2M',
        token_endpoint_auth_method: 'client_secret_basic',
        grant_types: ['client_credentials'],
        response_types: [],
        scope: machineScope,
      }),
    )
    const response = await fetchLocal(
      issuerEndpoint(issuer, metadata.token_endpoint),
      clientCredentialsRequest(client, { scope: machineScope, resource: audience }),
    )
    const body = await response.json()
    expect(response.status, `POST /token ${JSON.stringify(body)}`).toBe(200)
    expect(body).not.toHaveProperty('id_token')
    expect(jwtParts(body.access_token)[0]).toMatchObject({ alg, typ: 'at+jwt' })
    const verified = await verifyToken(body.access_token, {
      jwtKey: await publicKeys(),
      issuer,
      audience,
    })
    expect(verified).toMatchObject({
      ok: true,
      value: { client_id: client.client_id, sub: client.client_id, scope: machineScope },
    })
  })
  it('returns a JARM authorization code signed with ML-DSA-65 and redeems it', async () => {
    const { callback, state, verifier } = await authorizeRedirect({ response_mode: 'query.jwt' })
    expect(callback.searchParams.get('code')).toBeNull()
    const claims = await verifyAuthorizationResponse(callback.searchParams.get('response'))
    expect(claims).toMatchObject({ state })
    expect(typeof claims.code).toBe('string')
    const tokens = await token({
      grant_type: 'authorization_code',
      code: claims.code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource: audience,
    })
    await expectHumanTokens(tokens)
  })

  it('refuses hash-bound response types with a signed unsupported_response_type error', async () => {
    for (const responseType of ['code id_token', 'id_token', 'code token']) {
      const { callback, state } = await authorizeRedirect({
        response_type: responseType,
        response_mode: 'query.jwt',
      })
      const claims = await verifyAuthorizationResponse(callback.searchParams.get('response'))
      expect(claims, responseType).toMatchObject({ error: 'unsupported_response_type', state })
      expect(claims).not.toHaveProperty('code')
      expect(claims).not.toHaveProperty('id_token')
    }
    expect(metadata.response_types_supported).toEqual(['code'])
    expect(metadata.claims_supported).not.toContain('c_hash')
    expect(metadata.claims_supported).not.toContain('at_hash')
  })

  it('ends a session on an ML-DSA-65 id_token_hint over GET and treats a classical hint as none', async () => {
    const { tokens } = await authorizationCode()
    async function endSession(hint) {
      const url = issuerEndpoint(issuer, metadata.end_session_endpoint)
      url.search = new URLSearchParams({
        id_token_hint: hint,
        client_id: human.client_id,
      }).toString()
      const response = await fetchLocal(url)
      expect(response.status).toBe(200)
      return { urlLength: url.href.length, html: await response.text() }
    }
    const genuine = await endSession(tokens.id_token)
    expect(genuine.html).toContain('You have signed out')
    expect(genuine.html).not.toContain('name="confirm"')
    expect(genuine.urlLength).toBeGreaterThan(4412)
    expect(genuine.urlLength).toBeLessThan(16 * 1024)
    const forged = await endSession(await forgeClassical(tokens.id_token, 'JWT'))
    expect(forged.html).toContain('name="confirm"')
  })

  it('issues a password reset link through the route with the ML-DSA-65 signer', async () => {
    const count = async () =>
      (
        await shared.d1(
          `SELECT COUNT(*) AS n FROM password_reset_tokens WHERE purpose = 'password_reset';`,
          'count reset tokens',
        )
      )[0].n
    const before = await count()
    const response = await fetchLocal(
      `${issuer}/auth/forgot-password`,
      postJson({ email: shared.adminEmail }),
    )
    expect(response.status, await response.text()).toBe(200)
    expect(await count()).toBe(before + 1)
  })
})
