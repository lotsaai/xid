import { Buffer } from 'node:buffer'
import * as v from 'valibot'
import { discover, fetchJson, nonempty, parseCompactJwt, trustedUrl } from './trust.mjs'

const envSchema = v.object({
  XID_ISSUER: nonempty,
  XID_AUDIENCE: nonempty,
  XID_SCOPE: nonempty,
  XID_PROBE_CLIENT_ID: nonempty,
  XID_PROBE_CLIENT_SECRET: nonempty,
  XID_PROBE_RESOURCE_URL: nonempty,
  XID_PROBE_WRONG_ORG: v.pipe(v.string(), v.regex(/^[A-Za-z0-9_-]{1,128}(?![\s\S])/)),
  XID_ALLOW_LOOPBACK_HTTP: v.optional(v.string()),
})

async function probe() {
  const env = v.parse(envSchema, process.env)
  const resource = trustedUrl(env.XID_PROBE_RESOURCE_URL, true)
  const org = /^\/v1\/orgs\/([A-Za-z0-9_-]{1,128})\/resource$/.exec(resource.pathname)?.[1]
  if (!org || resource.search || org === env.XID_PROBE_WRONG_ORG)
    throw new Error('Invalid probe resource or wrong org')
  const allowLoopbackHttp = env.XID_ALLOW_LOOPBACK_HTTP === '1'
  const { raw, url } = await discover(env.XID_ISSUER, allowLoopbackHttp)
  const tokenUrl = trustedUrl(v.parse(nonempty, raw.token_endpoint), allowLoopbackHttp, url.origin)
  const formEncode = (value) => new URLSearchParams([['', value]]).toString().slice(1)
  const basic = Buffer.from(
    `${formEncode(env.XID_PROBE_CLIENT_ID)}:${formEncode(env.XID_PROBE_CLIENT_SECRET)}`,
  ).toString('base64')
  const { access_token: token } = v.parse(
    v.object({
      access_token: nonempty,
      token_type: v.pipe(v.string(), v.regex(/^Bearer(?![\s\S])/i)),
    }),
    await fetchJson(tokenUrl, {
      method: 'POST',
      headers: { authorization: `Basic ${basic}` },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        resource: env.XID_AUDIENCE,
        scope: env.XID_SCOPE,
      }),
    }),
  )

  // Structure only, so a malformed or non-PQ token is never forwarded; the API verifies the signature.
  const jwt = parseCompactJwt(token)
  if (!jwt) throw new Error('Issued token is not a compact ML-DSA-65 access JWT')
  const authorization = `Bearer ${token}`
  const call = async (url) => {
    const response = await fetch(url, {
      headers: { authorization },
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    })
    if (response.status === 403) {
      const denied = v.parse(v.object({ error: nonempty }), await response.json())
      return { status: response.status, error: denied.error }
    }
    if (response.status !== 200) {
      await response.body?.cancel()
      return { status: response.status }
    }
    const body = v.parse(v.object({ org_id: nonempty, client_id: nonempty }), await response.json())
    return { status: response.status, body }
  }
  const accepted = await call(resource)
  const denied = await call(new URL(`/v1/orgs/${env.XID_PROBE_WRONG_ORG}/resource`, resource))
  process.stdout.write(
    `${JSON.stringify({
      kid: jwt.header.kid,
      jwtBytes: Buffer.byteLength(token),
      authorizationValueBytes: Buffer.byteLength(authorization),
      authorizationLineBytes: Buffer.byteLength(`Authorization: ${authorization}\r\n`),
      correctOrgStatus: accepted.status,
      wrongOrgStatus: denied.status,
    })}\n`,
  )
  if (
    accepted.status !== 200 ||
    accepted.body?.org_id !== org ||
    accepted.body?.client_id !== env.XID_PROBE_CLIENT_ID ||
    denied.status !== 403 ||
    denied.error !== 'forbidden'
  ) {
    throw new Error('Unexpected resource server result')
  }
}

try {
  await probe()
} catch {
  console.error(
    'Staging probe failed. Check discovery, token grant, ingress limits, and resource server config.',
  )
  process.exitCode = 1
}
