import { Buffer } from 'node:buffer'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
import * as v from 'valibot'
import { createMachineOrgAuthorizer } from './machine-org-authorization.mjs'
import { algorithm, createKeyLookup, issuerUrl, nonempty, parseCompactJwt } from './trust.mjs'

const authorizationLimit = 8192
const aggregateHeaderLimit = 16 * 1024
const scopeToken = '[\\x21\\x23-\\x5B\\x5D-\\x7E]+'
const endOfInput = '(?![\\s\\S])'
const scope = v.pipe(v.string(), v.regex(new RegExp(`^${scopeToken}${endOfInput}`)))
const scopes = v.pipe(
  v.string(),
  v.regex(new RegExp(`^${scopeToken}( ${scopeToken})*${endOfInput}`)),
)
const bearer = v.pipe(
  v.string(),
  v.maxLength(authorizationLimit),
  v.regex(/^Bearer +[A-Za-z0-9_.-]+$/i),
)
const date = v.pipe(v.number(), v.finite())
const claims = v.object({
  iss: nonempty,
  aud: v.union([nonempty, v.pipe(v.array(nonempty), v.minLength(1))]),
  exp: date,
  iat: date,
  nbf: v.optional(date),
  sub: nonempty,
  jti: nonempty,
  client_id: nonempty,
  tenant_id: nonempty,
  active_org_id: v.nullish(nonempty),
  org_id: v.optional(nonempty),
  org: v.optional(v.object({ id: nonempty })),
  scope: v.optional(scopes),
  cnf: v.optional(v.never()),
})
const configSchema = v.object({
  issuer: nonempty,
  tenantId: nonempty,
  audience: nonempty,
  requiredScope: scope,
  bindings: v.unknown(),
  allowLoopbackHttp: v.boolean(),
  host: nonempty,
  port: v.pipe(v.number(), v.integer(), v.minValue(0), v.maxValue(65535)),
})

export function readConfig(env) {
  const config = v.parse(configSchema, {
    issuer: env.XID_ISSUER,
    tenantId: env.XID_TENANT_ID,
    audience: env.XID_AUDIENCE,
    requiredScope: env.XID_SCOPE,
    bindings: JSON.parse(env.XID_CLIENT_ORGS ?? 'null'),
    allowLoopbackHttp: env.XID_ALLOW_LOOPBACK_HTTP === '1',
    host: env.HOST ?? '127.0.0.1',
    port: Number(env.PORT ?? 8789),
  })
  issuerUrl(config.issuer, config.allowLoopbackHttp)
  return config
}

async function authenticate(token, config, findKey) {
  const jwt = parseCompactJwt(token)
  // Shape check only, before any issuer contact; claims are not trusted until the signature verifies.
  const result = jwt && v.safeParse(claims, jwt.payload)
  if (!result?.success) return { status: 401 }
  const { key, unavailable } = await findKey(jwt.header.kid)
  if (unavailable) return { status: 503 }
  if (
    !key ||
    !(await crypto.subtle.verify(
      algorithm,
      key,
      jwt.signature,
      Buffer.from(jwt.signingInput, 'ascii'),
    ))
  ) {
    return { status: 401 }
  }

  const c = result.output
  const now = Date.now() / 1000
  const audiences = Array.isArray(c.aud) ? c.aud : [c.aud]
  if (
    c.iss !== config.issuer ||
    !audiences.includes(config.audience) ||
    c.exp <= now ||
    c.iat > now ||
    c.iat >= c.exp ||
    (c.nbf !== undefined && c.nbf > now) ||
    c.sub !== c.client_id
  ) {
    return { status: 401 }
  }
  return {
    machine: {
      issuer: c.iss,
      tenantId: c.tenant_id,
      clientId: c.client_id,
      claimedOrgIds: [c.active_org_id, c.org_id, c.org?.id].filter((id) => id != null),
    },
    scopes: c.scope?.split(' ') ?? [],
  }
}

function json(res, status, body, challenge) {
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    ...(challenge ? { 'www-authenticate': challenge } : {}),
  })
  res.end(JSON.stringify(body))
}

export function createResourceServer(config) {
  if (
    !globalThis.SubtleCrypto?.supports?.('verify', algorithm) ||
    !SubtleCrypto.supports('importKey', algorithm)
  ) {
    throw new Error('Native ML-DSA-65 Web Crypto required (Node 24.24+)')
  }
  const authorizeOrg = createMachineOrgAuthorizer(config)
  const findKey = createKeyLookup(config)
  async function handle(req, res) {
    if (req.method === 'GET' && req.url === '/healthz') return json(res, 200, { ok: true })
    const orgId =
      req.method === 'GET' && /^\/v1\/orgs\/([A-Za-z0-9_-]{1,128})\/resource$/.exec(req.url)?.[1]
    if (!orgId) return json(res, 404, { error: 'not_found' })
    const values = req.headersDistinct.authorization ?? []
    if (values.length === 0) return json(res, 401, { error: 'unauthorized' }, 'Bearer')
    if (values.some((value) => Buffer.byteLength(value) > authorizationLimit)) {
      return json(res, 431, { error: 'request_header_fields_too_large' })
    }
    const parsed = v.safeParse(bearer, values.length === 1 ? values[0] : null)
    const identity = parsed.success
      ? await authenticate(
          parsed.output.slice(parsed.output.indexOf(' ') + 1).trimStart(),
          config,
          findKey,
        )
      : { status: 401 }
    if (identity.status === 503) return json(res, 503, { error: 'temporarily_unavailable' })
    if (identity.status === 401)
      return json(res, 401, { error: 'invalid_token' }, 'Bearer error="invalid_token"')
    if (!identity.scopes.includes(config.requiredScope)) {
      return json(res, 403, { error: 'insufficient_scope' }, 'Bearer error="insufficient_scope"')
    }
    if (!authorizeOrg(identity.machine, orgId)) return json(res, 403, { error: 'forbidden' })
    return json(res, 200, { org_id: orgId, client_id: identity.machine.clientId })
  }
  const server = createServer(
    { maxHeaderSize: aggregateHeaderLimit, headersTimeout: 10_000, requestTimeout: 15_000 },
    (req, res) => {
      void handle(req, res).catch((error) => {
        console.error('Resource request failed:', error.name)
        if (!res.headersSent) json(res, 500, { error: 'server_error' })
        else res.destroy()
      })
    },
  )
  server.maxHeadersCount = 0 // Byte cap still applies; do not hide duplicate Authorization headers.
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = readConfig(process.env)
  const server = createResourceServer(config)
  server.listen(config.port, config.host, () => {
    process.stdout.write(
      `PQ resource server listening on ${config.host}:${server.address().port}\n`,
    )
  })
}
