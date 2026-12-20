import { createServer } from 'node:http'
import { once } from 'node:events'
import { importJwkForVerify, verifyJwt } from '@xid-kit/crypto'

export function fetchLocal(url, init) {
  const endpoint = new URL(url)
  if (
    endpoint.protocol !== 'http:' ||
    !['localhost', '127.0.0.1'].includes(endpoint.hostname) ||
    endpoint.username ||
    endpoint.password
  ) {
    throw new Error('Resource smoke requires loopback HTTP')
  }
  return fetch(endpoint, { ...init, redirect: 'error', signal: AbortSignal.timeout(10000) })
}

export async function fetchDiscovery(issuer) {
  const response = await fetchLocal(`${issuer}/.well-known/openid-configuration`)
  if (!response.ok) throw new Error(`Discovery returned ${response.status}`)
  const metadata = await response.json()
  if (metadata.issuer !== issuer) throw new Error('Discovery issuer mismatch')
  return metadata
}

export async function startEs256ResourceServer({ issuer, audience, scope }) {
  const metadata = await fetchDiscovery(issuer)
  const jwksUri = new URL(metadata.jwks_uri)
  if (jwksUri.origin !== issuer) throw new Error('JWKS must use the issuer origin')
  const response = await fetchLocal(jwksUri)
  if (!response.ok) throw new Error(`JWKS returned ${response.status}`)
  const jwks = await response.json()
  const keys = await Promise.all(
    jwks.keys
      .filter((jwk) => jwk.alg === 'ES256' && jwk.kty === 'EC' && jwk.crv === 'P-256')
      .map(async (jwk) => ({
        kid: jwk.kid,
        alg: jwk.alg,
        publicKey: await importJwkForVerify(jwk),
      })),
  )
  if (keys.length === 0) throw new Error('JWKS has no ES256 verification key')

  async function authorize(request, reply) {
    if (request.method !== 'GET' || request.url !== '/resource') {
      reply.writeHead(404).end()
      return
    }
    const bearer = /^Bearer (\S+)$/i.exec(request.headers.authorization ?? '')
    const verified =
      bearer &&
      (await verifyJwt(
        bearer[1],
        { keys },
        {
          expectedIssuer: issuer,
          expectedAudience: audience,
        },
      ))
    if (!verified?.ok || verified.value.header.typ !== 'at+jwt') {
      reply.writeHead(401, { 'www-authenticate': 'Bearer' }).end()
      return
    }
    const { client_id, sub, cnf } = verified.value.payload
    if (typeof client_id !== 'string' || client_id.length === 0 || sub !== client_id || cnf) {
      reply.writeHead(401, { 'www-authenticate': 'Bearer' }).end()
      return
    }
    const grantedScope = verified.value.payload.scope
    if (typeof grantedScope !== 'string' || !grantedScope.split(' ').includes(scope)) {
      reply.writeHead(403).end()
      return
    }
    reply.writeHead(200, { 'content-type': 'application/json' }).end(
      JSON.stringify({
        client_id,
        tenant_id: verified.value.payload.tenant_id,
        alg: verified.value.header.alg,
        kid: verified.value.header.kid,
      }),
    )
  }

  const server = createServer((request, reply) => {
    void authorize(request, reply).catch((error) => reply.destroy(error))
  })
  const listening = once(server, 'listening')
  server.listen(0, '127.0.0.1')
  await listening
  return {
    url: `http://127.0.0.1:${server.address().port}/resource`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()))
      }),
  }
}
