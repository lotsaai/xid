// /userinfo for an mTLS certificate-bound user access token (RFC 8705 3): the token comes from the
// real /token authorization_code path for a tls_client_auth client, then /userinfo must see the
// same verified client certificate. Cloudflare TLS metadata is mocked via x-mock-tls-client-auth.

import { describe, expect, it } from 'vitest'
import {
  buildAccessTokenClaims,
  computeS256Challenge,
  generateCodeVerifier,
  signAccessTokenClaims,
} from '@xid-kit/protocol'
import { base64UrlDecodeToString, loadSigningKey } from '@xid-kit/crypto'
import type { TenantContext } from '@xid-kit/types'
import type { Hono } from 'hono'
import type { XidHonoEnv } from '../../lib/types'
import { registerTokenRoutes } from '../token'
import { registerUserinfoRoutes } from '../userinfo'
import { buildTestTenant, makeApp, makeEnv, makeFakeD1, makeFakeKv, type TableSet } from './helpers'

const CLIENT_ID = 'mtls_client'
const USER_ID = 'u_1'
const REDIRECT_URI = 'https://rp.example/cb'

function tlsHeader(over: Record<string, unknown> = {}): string {
  return JSON.stringify({
    certVerified: 'SUCCESS',
    certSubjectDN: 'CN=client.example.com',
    certIssuerDN: 'CN=Test CA',
    certFingerprintSHA256: new Array(32).fill('AB').join(':'),
    ...over,
  })
}

function clientRow(): Record<string, unknown> {
  return {
    id: 'app_1',
    tenant_id: 't_1',
    client_id: CLIENT_ID,
    client_secret_hash: null,
    client_type: 'confidential',
    token_endpoint_auth_method: 'tls_client_auth',
    jwks: null,
    redirect_uris: JSON.stringify([REDIRECT_URI]),
    post_logout_redirect_uris: JSON.stringify([]),
    allowed_grant_types: JSON.stringify(['authorization_code']),
    allowed_response_types: JSON.stringify(['code']),
    allowed_scopes: JSON.stringify(['openid', 'profile']),
    require_pkce: 1,
    dpop_bound_access_tokens: 0,
    access_token_format: 'jwt',
    access_token_ttl_sec: 3600,
    id_token_signed_alg: 'ES256',
    first_party: 0,
    require_org_context: 0,
    custom_claims_config: JSON.stringify({ tlsClientAuthSubjectDn: 'CN=client.example.com' }),
    registration_access_token_hash: null,
    project_id: null,
    backchannel_logout_uri: null,
    frontchannel_logout_uri: null,
    status: 'active',
    created_at: Date.now(),
    updated_at: Date.now(),
  }
}

function codeRow(challenge: string): Record<string, unknown> {
  return {
    code: 'ac_mtls',
    tenant_id: 't_1',
    client_id: CLIENT_ID,
    user_id: USER_ID,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile',
    nonce: 'n_1',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    dpop_jkt: null,
    auth_time: Date.now() - 5000,
    acr: null,
    amr: null,
    resource: null,
    authorization_details: null,
    consumed_at: null,
    expires_at: Date.now() + 60_000,
    created_at: Date.now(),
  }
}

function userRow(): Record<string, unknown> {
  return {
    id: USER_ID,
    tenant_id: 't_1',
    username: 'alice',
    external_id: null,
    primary_email_id: null,
    primary_phone_id: null,
    first_name: 'Alice',
    last_name: 'Smith',
    display_name: 'Alice Smith',
    avatar_url: null,
    locale: 'en',
    timezone: null,
    public_metadata: '{}',
    private_metadata: '{}',
    unsafe_metadata: '{}',
    custom_attributes: '{}',
    status: 'active',
    deleted_at: null,
    created_at: Date.now(),
    updated_at: Date.now(),
  }
}

async function setup(): Promise<{
  ctx: TenantContext
  kekB64: string
  app: Hono<XidHonoEnv>
  env: Env
  verifier: string
}> {
  const { ctx, kekB64 } = await buildTestTenant()
  const verifier = generateCodeVerifier()
  const tables: TableSet = {
    applications: [clientRow()],
    authorization_codes: [codeRow(await computeS256Challenge(verifier))],
    users: [userRow()],
  }
  const env = makeEnv({ DB: makeFakeD1(tables), CACHE: makeFakeKv(), KEK: kekB64 })
  const app = makeApp(ctx, (a) => {
    registerTokenRoutes(a)
    registerUserinfoRoutes(a)
  })
  return { ctx, kekB64, app, env, verifier }
}

// Existing user issuance path: authorization_code at /token over the verified client certificate.
async function issueBoundUserToken(
  app: Hono<XidHonoEnv>,
  env: Env,
  verifier: string,
): Promise<string> {
  const res = await app.request(
    'https://acme.xid.dev/token',
    {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'x-mock-tls-client-auth': tlsHeader(),
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: 'ac_mtls',
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier,
        client_id: CLIENT_ID,
      }).toString(),
    },
    env,
  )
  expect(res.status).toBe(200)
  const body = (await res.json()) as Record<string, string>
  const payload = JSON.parse(
    base64UrlDecodeToString(body['access_token']!.split('.')[1]!),
  ) as Record<string, unknown>
  expect(payload['sub']).toBe(USER_ID)
  expect(payload['cnf']).toEqual({ 'x5t#S256': 'q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s' })
  return body['access_token']!
}

function userinfo(app: Hono<XidHonoEnv>, env: Env, token: string, tls?: string): Promise<Response> {
  const headers: Record<string, string> = { authorization: `Bearer ${token}` }
  if (tls !== undefined) headers['x-mock-tls-client-auth'] = tls
  return Promise.resolve(app.request('https://acme.xid.dev/userinfo', { headers }, env))
}

async function expectRejected(res: Response): Promise<void> {
  expect(res.status).toBe(401)
  expect(res.headers.get('www-authenticate')).toBe('Bearer error="invalid_token"')
  const body = (await res.json()) as Record<string, unknown>
  expect(body).toEqual({
    error: 'invalid_token',
    error_description: 'access token verification failed',
  })
}

function decodeKek(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0))
}

// A token signed by this issuer whose cnf x5t#S256 is not the canonical encoding /token writes.
async function mintWithCnf(
  ctx: TenantContext,
  kekB64: string,
  cnf: Record<string, unknown>,
): Promise<string> {
  const material = ctx.signingKeys.keys[0]!
  const key = await loadSigningKey(material.encryptedPrivateKey, decodeKek(kekB64))
  const claims = buildAccessTokenClaims({
    ctx,
    subject: { userId: USER_ID },
    clientId: CLIENT_ID,
    scope: 'openid profile',
    audience: CLIENT_ID,
    now: Math.floor(Date.now() / 1000),
    ttlSec: 3600,
  })
  ;(claims as Record<string, unknown>)['cnf'] = cnf
  return signAccessTokenClaims(ctx, key, claims)
}

describe('/userinfo mTLS certificate-bound user token', () => {
  it('matching verified certificate -> 200 claims', async () => {
    const { app, env, verifier } = await setup()
    const token = await issueBoundUserToken(app, env, verifier)
    const res = await userinfo(app, env, token, tlsHeader())
    expect(res.status).toBe(200)
    const body = (await res.json()) as Record<string, unknown>
    expect(body['sub']).toBe(USER_ID)
    expect(body['name']).toBe('Alice Smith')
  })

  it('no client certificate -> 401 invalid_token, no claims', async () => {
    const { app, env, verifier } = await setup()
    const token = await issueBoundUserToken(app, env, verifier)
    await expectRejected(await userinfo(app, env, token))
  })

  it('unverified client certificate -> 401 invalid_token', async () => {
    const { app, env, verifier } = await setup()
    const token = await issueBoundUserToken(app, env, verifier)
    await expectRejected(await userinfo(app, env, token, tlsHeader({ certVerified: 'FAILED' })))
  })

  it('different verified certificate -> 401 invalid_token', async () => {
    const { app, env, verifier } = await setup()
    const token = await issueBoundUserToken(app, env, verifier)
    const other = tlsHeader({ certFingerprintSHA256: 'cd'.repeat(32) })
    await expectRejected(await userinfo(app, env, token, other))
  })

  it('malformed certificate fingerprint -> 401 invalid_token', async () => {
    const { app, env, verifier } = await setup()
    const token = await issueBoundUserToken(app, env, verifier)
    await expectRejected(
      await userinfo(app, env, token, tlsHeader({ certFingerprintSHA256: 'ab'.repeat(31) })),
    )
  })

  it('signed non-canonical x5t#S256 (hex text) -> 401 even with the matching certificate', async () => {
    const { ctx, kekB64, app, env } = await setup()
    const token = await mintWithCnf(ctx, kekB64, { 'x5t#S256': 'ab'.repeat(32) })
    await expectRejected(await userinfo(app, env, token, tlsHeader()))
  })

  it('signed non-string x5t#S256 -> 401 invalid_token', async () => {
    const { ctx, kekB64, app, env } = await setup()
    const token = await mintWithCnf(ctx, kekB64, { 'x5t#S256': 42 })
    await expectRejected(await userinfo(app, env, token, tlsHeader()))
  })

  it('DPoP cnf.jkt token keeps the DPoP challenge, not the mTLS path', async () => {
    const { ctx, kekB64, app, env } = await setup()
    const token = await mintWithCnf(ctx, kekB64, { jkt: 'j'.repeat(43) })
    const res = await userinfo(app, env, token, tlsHeader())
    expect(res.status).toBe(401)
    expect(res.headers.get('www-authenticate')).toBe('DPoP error="invalid_token"')
  })
})
