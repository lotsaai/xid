// /v1/platform/pq-signing-keys: publish and activate optional ML-DSA-65 client_credentials instance
// keys. Key rows live in the sole signing source, instance_signing_keys (alg = 'ML-DSA-65'); this
// module reads and writes only that lane, and classical /v1/platform/signing-keys only the other. A
// key is first published to JWKS as next; only after the JWKS cache window can an Instance Manager
// explicitly activate it (warm-cache rotation). The old active key becomes retiring and the daily
// cron retires it.

import { generateMlDsaSigningKey } from '@xid-kit/crypto'
import { schema } from '@xid-kit/db'
import { PQ_SIGNING_ALG, TOKEN_POLICY_BOUNDS } from '@xid-kit/types'
import { and, eq, inArray } from 'drizzle-orm'
import { Hono } from 'hono'
import * as v from 'valibot'
import { AppError } from '../lib/errors'
import { createPersistedId } from '../lib/persisted-id'
import { requireStepUp } from '../lib/step-up'
import { JWKS_CACHE_TTL_SEC } from '../lib/ttl'
import type { XidHonoEnv } from '../lib/types'
import { decodeKek } from '../oidc/shared'
import {
  enqueuePersistedPlatformAudit,
  prepareConditionalPlatformAuditOutboxInsert,
} from './audit-outbox'
import { loadInstance } from './settings'
import { managementDb, requireInstanceManager } from './shared'

const app = new Hono<XidHonoEnv>()

const KEK_VERSION = 1
const VISIBLE_STATUSES = ['next', 'active', 'retiring'] as const
type VisibleStatus = (typeof VISIBLE_STATUSES)[number]
const JWKS_CACHE_TTL_MS = JWKS_CACHE_TTL_SEC * 1000
const RETIRING_GRACE_MS = TOKEN_POLICY_BOUNDS.accessTokenTtlSec.max * 1000 + JWKS_CACHE_TTL_MS
const kidSchema = v.pipe(v.string(), v.minLength(1), v.maxLength(128))

export type PlatformPqSigningKey = {
  kid: string
  alg: string
  status: VisibleStatus
  createdAt: number
  activatedAt: number | null
  retireAfter: number | null
  activatableAt: number | null
}

function isVisibleStatus(status: string): status is VisibleStatus {
  return (VISIBLE_STATUSES as readonly string[]).includes(status)
}

// Projects only public-key metadata columns; the private-key ciphertext triple never enters the
// response.
async function loadVisibleKeys(env: Env, instanceId: string): Promise<PlatformPqSigningKey[]> {
  const t = schema.instanceSigningKeys
  const rows = await managementDb(env)
    .select({
      kid: t.kid,
      alg: t.alg,
      status: t.status,
      createdAt: t.createdAt,
      activatedAt: t.activatedAt,
      retireAfter: t.retireAfter,
    })
    .from(t)
    .where(
      and(
        eq(t.instanceId, instanceId),
        eq(t.alg, PQ_SIGNING_ALG),
        inArray(t.status, [...VISIBLE_STATUSES]),
      ),
    )
  return rows.flatMap((row) => {
    if (!isVisibleStatus(row.status)) return []
    const createdAt = row.createdAt.getTime()
    return [
      {
        kid: row.kid,
        alg: row.alg,
        status: row.status,
        createdAt,
        activatedAt: row.activatedAt?.getTime() ?? null,
        retireAfter: row.retireAfter?.getTime() ?? null,
        activatableAt: row.status === 'next' ? createdAt + JWKS_CACHE_TTL_MS : null,
      },
    ]
  })
}

function parseKid(raw: string): string {
  const parsed = v.safeParse(kidSchema, raw)
  if (!parsed.success) {
    throw new AppError('validation_failed', { httpStatus: 422, meta: { paramName: 'kid' } })
  }
  return parsed.output
}

app.get('/', async (c) => {
  await requireInstanceManager(c)
  const instance = await loadInstance(c.env)
  return c.json({ data: await loadVisibleKeys(c.env, instance.id) })
})

// Publish next: 503 when the runtime lacks ML-DSA-65; never falls back to another algorithm or a
// third-party implementation.
app.post('/', async (c) => {
  const session = await requireInstanceManager(c)
  await requireStepUp(c, c.get('tenant'), session)
  const instance = await loadInstance(c.env)
  const kid = `pq_${crypto.randomUUID()}`
  const kekRaw = decodeKek(c.env.KEK)
  const generated = await generateMlDsaSigningKey({ kid, kekRaw, kekVersion: KEK_VERSION }).finally(
    () => kekRaw.fill(0),
  )
  if (!generated.ok) throw new AppError('temporarily_unavailable', { httpStatus: 503 })
  const material = generated.value
  const enc = material.encryptedPrivateKey
  const now = Date.now()
  const noNext = {
    sql: `NOT EXISTS (
      SELECT 1 FROM instance_signing_keys
       WHERE instance_id = ? AND alg = 'ML-DSA-65' AND status = 'next'
    )`,
    bindings: [instance.id],
  }
  const audit = prepareConditionalPlatformAuditOutboxInsert(
    c.env,
    {
      tenantId: 'platform',
      action: 'platform.pq_signing_key.published',
      actorId: session.userId,
      payload: {
        targetType: 'instance_signing_key',
        targetId: kid,
        instanceId: instance.id,
        kid,
        alg: PQ_SIGNING_ALG,
      },
    },
    noNext,
    now,
  )
  const [auditResult, insert] = await c.env.DB.batch([
    audit.statement,
    c.env.DB.prepare(
      `INSERT INTO instance_signing_keys (
         id, instance_id, kid, alg, public_key_jwk, private_key_iv, private_key_ciphertext,
         private_key_tag, kek_version, status, activated_at, retire_after, created_at, updated_at
       )
       SELECT ?, ?, ?, 'ML-DSA-65', ?, ?, ?, ?, ?, 'next', NULL, NULL, ?, ?
        WHERE ${noNext.sql}`,
    ).bind(
      createPersistedId('signingKey'),
      instance.id,
      kid,
      JSON.stringify(material.publicKeyJwk),
      enc.iv,
      enc.ciphertext,
      enc.tag,
      enc.kekVersion,
      now,
      now,
      ...noNext.bindings,
    ),
  ])
  const auditPersisted = auditResult?.meta.changes === 1
  const inserted = insert?.meta.changes === 1
  if (auditPersisted !== inserted) throw new AppError('internal_error', { httpStatus: 500 })
  if (!inserted) throw new AppError('conflict', { httpStatus: 409 })

  // No KV purge needed: the /jwks cache key includes the PQ kid set, so once the new kid is stored
  // no issuer hits the old cache entry.
  await enqueuePersistedPlatformAudit(c.env, audit)
  return c.json({ data: await loadVisibleKeys(c.env, instance.id) }, 201)
})

app.post('/:kid/activate', async (c) => {
  const session = await requireInstanceManager(c)
  await requireStepUp(c, c.get('tenant'), session)
  const kid = parseKid(c.req.param('kid'))
  const instance = await loadInstance(c.env)
  const keys = await loadVisibleKeys(c.env, instance.id)
  const target = keys.find((key) => key.kid === kid)
  if (!target) throw new AppError('not_found', { httpStatus: 404 })
  const now = Date.now()
  if (target.status !== 'next' || target.createdAt + JWKS_CACHE_TTL_MS > now) {
    throw new AppError('conflict', { httpStatus: 409 })
  }
  const previous = keys.find((key) => key.status === 'active') ?? null
  const audit = prepareConditionalPlatformAuditOutboxInsert(
    c.env,
    {
      tenantId: 'platform',
      action: 'platform.pq_signing_key.activated',
      actorId: session.userId,
      payload: {
        targetType: 'instance_signing_key',
        targetId: kid,
        instanceId: instance.id,
        kid,
        alg: PQ_SIGNING_ALG,
        previousKid: previous?.kid ?? null,
      },
    },
    {
      sql: `EXISTS (
        SELECT 1 FROM instance_signing_keys
         WHERE instance_id = ? AND kid = ? AND alg = 'ML-DSA-65' AND status = 'next'
           AND created_at <= ?
      )`,
      bindings: [instance.id, kid, now - JWKS_CACHE_TTL_MS],
    },
    now,
  )
  const gate = audit.mutationGate
  const [auditResult, , activation] = await c.env.DB.batch([
    audit.statement,
    c.env.DB.prepare(
      `UPDATE instance_signing_keys
          SET status = 'retiring', retire_after = ?, updated_at = ?
        WHERE instance_id = ? AND alg = 'ML-DSA-65' AND status = 'active' AND kid <> ?
          AND ${gate.sql}`,
    ).bind(now + RETIRING_GRACE_MS, now, instance.id, kid, ...gate.bindings),
    c.env.DB.prepare(
      `UPDATE instance_signing_keys
          SET status = 'active', activated_at = ?, retire_after = NULL, updated_at = ?
        WHERE instance_id = ? AND kid = ? AND alg = 'ML-DSA-65' AND status = 'next'
          AND ${gate.sql}`,
    ).bind(now, now, instance.id, kid, ...gate.bindings),
  ])
  const auditPersisted = auditResult?.meta.changes === 1
  const activated = activation?.meta.changes === 1
  if (auditPersisted !== activated) throw new AppError('internal_error', { httpStatus: 500 })
  if (!activated) throw new AppError('conflict', { httpStatus: 409 })

  await enqueuePersistedPlatformAudit(c.env, audit)
  return c.json({ data: await loadVisibleKeys(c.env, instance.id) })
})

export function registerPlatformPqSigningKeyRoutes(honoApp: Hono<XidHonoEnv>): void {
  honoApp.route('/v1/platform/pq-signing-keys', app)
}
