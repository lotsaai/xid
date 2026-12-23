import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

// Offline: every fixture, mutation or cleanup suite must refuse on the Lotsa target before any
// network request or subprocess (Wrangler D1, Chrome) starts. No force flag exists.
const spawn = vi.fn(() => {
  throw new Error('spawn must not run')
})
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal()),
  spawn,
}))

const SUITES = [
  ['smoke-production', 'runProductionSmoke'],
  ['smoke-production-auth', 'runProductionAuthSmoke'],
  ['smoke-production-browser', 'runProductionBrowserSmoke'],
  ['smoke-production-enterprise-sso', 'runProductionEnterpriseSsoSmoke'],
  ['smoke-production-magic-link', 'runProductionMagicLinkSmoke'],
  ['smoke-production-mfa-sms', 'runProductionMfaSmsSmoke'],
  ['smoke-production-password-reset', 'runProductionPasswordResetSmoke'],
  ['smoke-production-phone-otp', 'runProductionPhoneOtpSmoke'],
  ['smoke-production-social-oauth', 'runProductionSocialOauthSmoke'],
]

const fetchSpy = vi.fn(() => {
  throw new Error('fetch must not run')
})

beforeAll(() => {
  // Harness modules require operator inputs at import; placeholders never leave the process.
  process.env['XID_PRODUCTION_EMAIL'] = 'unit-test@example.com'
  process.env['XID_PRODUCTION_BROWSER_PASSWORD'] = 'unit-test-browser-password'
  process.env['XID_PRODUCTION_PASSWORD_RESET_OLD_PASSWORD'] = 'unit-test-old-password'
  process.env['XID_PRODUCTION_PASSWORD_RESET_NEW_PASSWORD'] = 'unit-test-new-password'
  vi.stubGlobal('fetch', fetchSpy)
})

afterEach(() => {
  spawn.mockClear()
  fetchSpy.mockClear()
})

describe('Lotsa fixture suite refusal', () => {
  it.each(SUITES)('%s refuses before any side effect', async (file, exportName) => {
    const harness = await import(`./harness/${file}.mjs`)
    await expect(harness[exportName]()).rejects.toThrow(/refused on https:\/\/xid\.lotsa\.ai/)
    expect(fetchSpy).not.toHaveBeenCalled()
    expect(spawn).not.toHaveBeenCalled()
  })

  it('refusal has no override: force-style variables do not unlock it', async () => {
    process.env['XID_PRODUCTION_FORCE'] = '1'
    process.env['XID_ALLOW_PRODUCTION_MUTATION'] = '1'
    try {
      const { refuseFixtureSuite } = await import('./harness/production-auth.mjs')
      expect(() => refuseFixtureSuite('unit')).toThrow(/refused on https:\/\/xid\.lotsa\.ai/)
    } finally {
      delete process.env['XID_PRODUCTION_FORCE']
      delete process.env['XID_ALLOW_PRODUCTION_MUTATION']
    }
  })
})

describe('remote D1 statements are read-only', () => {
  it.each([
    'DELETE FROM users',
    'INSERT INTO organizations (id) VALUES (1)',
    "UPDATE organizations SET hosted_auth = '{}'",
    'REPLACE INTO users (id) VALUES (1)',
    'WITH x AS (SELECT 1) DELETE FROM users',
    'SELECT 1; DELETE FROM users',
    'select 1;delete from users',
    'DROP TABLE users',
    '',
  ])('refuses %j before Wrangler runs', async (sql) => {
    const { d1 } = await import('./harness/production-auth.mjs')
    const runCommand = vi.fn()
    await expect(d1(sql, 'unit', { runCommand })).rejects.toThrow(/read-only/)
    expect(runCommand).not.toHaveBeenCalled()
  })

  it('still runs a single SELECT', async () => {
    const { d1 } = await import('./harness/production-auth.mjs')
    const runCommand = vi.fn(async () => JSON.stringify([{ success: true, results: [{ one: 1 }] }]))
    await expect(d1('SELECT 1;', 'unit', { runCommand })).resolves.toEqual([{ one: 1 }])
  })

  it('smoke residue sweep cannot delete through the default executor', async () => {
    const { smokeResidueDeleteSql, d1 } = await import('./harness/production-auth.mjs')
    const runCommand = vi.fn()
    await expect(d1(smokeResidueDeleteSql(), 'sweep', { runCommand })).rejects.toThrow(/read-only/)
    expect(runCommand).not.toHaveBeenCalled()
  })
})
