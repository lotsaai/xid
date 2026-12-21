import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

// Applies the real 0033 to a database migrated through 0032 and seeded with classical keys: every
// row survives, the classical lane keeps exactly the constraint older code relied on, and the PQ
// lane gets its own next and active constraints.

const migrationDir = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  '..',
  'packages',
  'db',
  'drizzle',
)
const PREVIOUS = '0032_session_auth_method.sql'
const MIGRATION = '0033_pq_signing_keys.sql'

function applyThrough(db, lastFile) {
  for (const file of readdirSync(migrationDir)
    .filter((name) => name.endsWith('.sql'))
    .sort()) {
    db.exec(readFileSync(join(migrationDir, file), 'utf8'))
    if (file === lastFile) return
  }
  throw new Error(`missing migration ${lastFile}`)
}

function insertKey(db, kid, status, alg = 'ES256') {
  db.prepare(
    `INSERT INTO instance_signing_keys (
       id, instance_id, kid, alg, public_key_jwk, private_key_iv, private_key_ciphertext,
       private_key_tag, kek_version, status, activated_at, retire_after, created_at, updated_at
     ) VALUES (?, 'inst_1', ?, ?, '{}', X'01', X'02', X'03', 1, ?, NULL, NULL, 1000, 1000)`,
  ).run(`sk_${kid}`, kid, alg, status)
}

function seededPreviousState() {
  const db = new DatabaseSync(':memory:')
  applyThrough(db, PREVIOUS)
  db.prepare(
    `INSERT INTO instances (
       id, name, primary_domain, mode, default_locale, data_residency, mfa_policy,
       password_policy, session_policy, status, created_at, updated_at
     ) VALUES ('inst_1', 'XID', 'xid.test', 'multi_tenant', 'en', 'us', 'optional',
       '{}', '{}', 'active', 1000, 1000)`,
  ).run()
  insertKey(db, 'k_active', 'active')
  insertKey(db, 'k_next', 'next')
  insertKey(db, 'k_retiring', 'retiring')
  insertKey(db, 'k_retired', 'retired')
  return db
}

function keys(db) {
  return db.prepare('SELECT * FROM instance_signing_keys ORDER BY kid').all()
}

const duplicate = /UNIQUE constraint failed/u

describe(`migration ${MIGRATION}`, () => {
  it('keeps every seeded key row and the classical next constraint', () => {
    const db = seededPreviousState()
    const before = keys(db)
    expect(() => insertKey(db, 'k_next_2', 'next')).toThrow(duplicate)

    db.exec(readFileSync(join(migrationDir, MIGRATION), 'utf8'))

    expect(keys(db)).toEqual(before)
    expect(() => insertKey(db, 'k_next_2', 'next')).toThrow(duplicate)
    expect(() => insertKey(db, 'k_next_rs', 'next', 'RS256')).toThrow(duplicate)
    expect(keys(db)).toEqual(before)
  })

  it('adds one next and one active per instance for the PQ lane only', () => {
    const db = seededPreviousState()
    db.exec(readFileSync(join(migrationDir, MIGRATION), 'utf8'))

    insertKey(db, 'pq_next', 'next', 'ML-DSA-65')
    insertKey(db, 'pq_active', 'active', 'ML-DSA-65')
    insertKey(db, 'pq_retiring_1', 'retiring', 'ML-DSA-65')
    insertKey(db, 'pq_retiring_2', 'retiring', 'ML-DSA-65')

    expect(() => insertKey(db, 'pq_next_2', 'next', 'ML-DSA-65')).toThrow(duplicate)
    expect(() => insertKey(db, 'pq_active_2', 'active', 'ML-DSA-65')).toThrow(duplicate)
    expect(
      db
        .prepare("SELECT kid FROM instance_signing_keys WHERE status = 'next' ORDER BY kid")
        .all()
        .map(({ kid }) => kid),
    ).toEqual(['k_next', 'pq_next'])
  })

  it('leaves exactly the replacement indexes with their predicates', () => {
    const db = seededPreviousState()
    db.exec(readFileSync(join(migrationDir, MIGRATION), 'utf8'))

    const indexes = db
      .prepare(
        `SELECT name, sql FROM sqlite_master
          WHERE type = 'index' AND tbl_name = 'instance_signing_keys'
            AND name LIKE 'instance_signing_keys_instance_%_unq' ORDER BY name`,
      )
      .all()
      .map(({ name, sql }) => [name, sql.replace(/\s+/gu, ' ')])

    expect(indexes).toEqual([
      [
        'instance_signing_keys_instance_kid_unq',
        expect.stringMatching(/^CREATE UNIQUE INDEX .* \(`instance_id`,`kid`\)$/u),
      ],
      [
        'instance_signing_keys_instance_next_unq',
        expect.stringMatching(
          /^CREATE UNIQUE INDEX .* \(`instance_id`\) WHERE "instance_signing_keys"\."status" = 'next' AND "instance_signing_keys"\."alg" <> 'ML-DSA-65'$/u,
        ),
      ],
      [
        'instance_signing_keys_instance_pq_active_unq',
        expect.stringMatching(
          /^CREATE UNIQUE INDEX .* \(`instance_id`\) WHERE "instance_signing_keys"\."status" = 'active' AND "instance_signing_keys"\."alg" = 'ML-DSA-65'$/u,
        ),
      ],
      [
        'instance_signing_keys_instance_pq_next_unq',
        expect.stringMatching(
          /^CREATE UNIQUE INDEX .* \(`instance_id`\) WHERE "instance_signing_keys"\."status" = 'next' AND "instance_signing_keys"\."alg" = 'ML-DSA-65'$/u,
        ),
      ],
    ])
  })
})
