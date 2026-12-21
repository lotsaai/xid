import { once } from 'node:events'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const verifierEntry = new URL('../../../../../scripts/pq-verifier/server.mjs', import.meta.url)
const require = createRequire(import.meta.url)

export async function pqD1Fixture() {
  if (!process.env.XID_SMOKE_PERSIST_PATH || !process.env.XID_SMOKE_PEPPER) {
    throw new Error('Run with pnpm --filter @xid-kit/server smoke:pq-resource-server')
  }
  const { d1 } = await import('./local-d1.mjs')
  return { d1 }
}

export async function startPqVerifier({ issuer, audience, scope, clientId, tenantId, orgId }) {
  const { createResourceServer, readConfig } = require(fileURLToPath(verifierEntry))
  const config = readConfig({
    XID_ISSUER: issuer,
    XID_TENANT_ID: tenantId,
    XID_AUDIENCE: audience,
    XID_SCOPE: scope,
    XID_CLIENT_ORGS: JSON.stringify([[clientId, orgId]]),
    XID_ALLOW_LOOPBACK_HTTP: '1',
    HOST: '127.0.0.1',
    PORT: '0',
  })
  const server = createResourceServer(config)
  const listening = once(server, 'listening')
  server.listen(config.port, config.host)
  await listening
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()))
      }),
  }
}
