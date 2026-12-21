import { once } from 'node:events'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { sqlString } from './local-oauth-http.mjs'

const verifierEntry = new URL('../../../../../scripts/pq-verifier/server.mjs', import.meta.url)
const require = createRequire(import.meta.url)
const retiringGraceMs = 60 * 60 * 1000

function sqlBlob(value) {
  return `X'${Buffer.from(value).toString('hex')}'`
}

export async function pqD1Fixture() {
  const rawKek = process.env.XID_SMOKE_KEK
  if (!process.env.XID_SMOKE_PERSIST_PATH || !rawKek) {
    throw new Error('Run with pnpm --filter @xid-kit/server smoke:pq-resource-server')
  }
  const { generateMlDsaSigningKey } = await import('@xid-kit/crypto')
  if (typeof generateMlDsaSigningKey !== 'function') {
    throw new Error('PQ issuer branch required: @xid-kit/crypto lacks generateMlDsaSigningKey')
  }
  const { d1 } = await import('./local-d1.mjs')
  const kekRaw = Buffer.from(rawKek, 'base64')
  return {
    d1,
    async insertKey(instanceId, kid, status) {
      const result = await generateMlDsaSigningKey({ kid, kekRaw, kekVersion: 1 })
      if (!result.ok) throw new Error('Native ML-DSA-65 key generation required (Node 24.24+)')
      const { publicKeyJwk, encryptedPrivateKey: key } = result.value
      const now = Date.now()
      await d1(
        `INSERT INTO instance_signing_keys (id, instance_id, kid, alg, public_key_jwk,
            private_key_iv, private_key_ciphertext, private_key_tag, kek_version, status,
            activated_at, retire_after, created_at, updated_at)
         VALUES (${sqlString(crypto.randomUUID())}, ${sqlString(instanceId)}, ${sqlString(kid)},
            'ML-DSA-65', ${sqlString(JSON.stringify(publicKeyJwk))}, ${sqlBlob(key.iv)},
            ${sqlBlob(key.ciphertext)}, ${sqlBlob(key.tag)}, ${key.kekVersion}, ${sqlString(status)},
            ${status === 'active' ? now : 'NULL'}, NULL, ${now}, ${now})`,
        'seed encrypted PQ signing key in isolated D1',
      )
    },
    async rotate(instanceId, previous, next) {
      const now = Date.now()
      const scope = `instance_id = ${sqlString(instanceId)}`
      await d1(
        `UPDATE instance_signing_keys
           SET status = 'retiring', retire_after = ${now + retiringGraceMs}, updated_at = ${now}
         WHERE ${scope} AND alg = 'ML-DSA-65' AND kid = ${sqlString(previous)} AND status = 'active';
         UPDATE instance_signing_keys
           SET status = 'active', activated_at = ${now}, retire_after = NULL, updated_at = ${now}
         WHERE ${scope} AND alg = 'ML-DSA-65' AND kid = ${sqlString(next)} AND status = 'next';`,
        'promote next PQ key in isolated D1',
      )
    },
  }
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
