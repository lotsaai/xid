import { afterEach, describe, expect, it } from 'vitest'
import {
  d1,
  productionBaseUrl,
  productionSurfaceBaseUrl,
  productionTenantBaseUrl,
  productionD1Args,
  workerFilter,
  dbBinding,
} from './harness/production-auth.mjs'
import {
  VERIFIED_WRANGLER_CONFIG_PATH,
  verifiedWranglerConfigArgs,
} from '../../apps/server/scripts/production-target.mjs'

const targetOverrideNames = ['XID_PRODUCTION_DB_BINDING', 'XID_PRODUCTION_WORKER_FILTER']
const originalTargetOverrides = Object.fromEntries(
  targetOverrideNames.map((name) => [name, process.env[name]]),
)

afterEach(() => {
  for (const name of targetOverrideNames) {
    const value = originalTargetOverrides[name]
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
})

describe('production auth D1 target', () => {
  it('rejects production host overrides', () => {
    expect(() => productionBaseUrl({ XID_PRODUCTION_BASE_URL: 'https://example.invalid' })).toThrow(
      'production base URL override is forbidden; use https://xid.lotsa.ai',
    )
    expect(productionBaseUrl({})).toBe('https://xid.lotsa.ai')
  })

  it('pins every Worker surface to the exact host', () => {
    for (const name of [
      'XID_PRODUCTION_SITE_BASE_URL',
      'XID_PRODUCTION_CONSOLE_BASE_URL',
      'XID_PRODUCTION_CORE_BASE_URL',
    ]) {
      expect(productionSurfaceBaseUrl(name, {})).toBe('https://xid.lotsa.ai')
      expect(productionSurfaceBaseUrl(name, { [name]: '  ' })).toBe('https://xid.lotsa.ai')
    }
  })

  it('pins the single tenant to the exact instance host and forbids tenant origins', () => {
    expect(productionTenantBaseUrl({})).toBe('https://xid.lotsa.ai')
    for (const value of [
      'https://default.xid.lotsa.ai',
      'https://xid.lotsa.ai',
      'https://xid.dev',
    ]) {
      expect(() => productionTenantBaseUrl({ XID_PRODUCTION_TENANT_BASE_URL: value })).toThrow(
        'XID_PRODUCTION_TENANT_BASE_URL is forbidden on the single-host target; use https://xid.lotsa.ai',
      )
    }
  })

  it('refuses any surface override, including the default host and loopback', () => {
    for (const value of [
      'https://xid.lotsa.ai',
      'https://site-preview.example/',
      'http://127.0.0.1:8788',
      'https://auth.lotsa.ai',
      'xid.dev',
    ]) {
      expect(() =>
        productionSurfaceBaseUrl('XID_PRODUCTION_CORE_BASE_URL', {
          XID_PRODUCTION_CORE_BASE_URL: value,
        }),
      ).toThrow(
        'XID_PRODUCTION_CORE_BASE_URL is forbidden on the single-host target; use https://xid.lotsa.ai',
      )
    }
    expect(() =>
      productionSurfaceBaseUrl('XID_PRODUCTION_SITE_BASE_URL', {
        XID_PRODUCTION_BASE_URL: 'https://example.invalid',
      }),
    ).toThrow('production base URL override is forbidden')
  })

  it('uses the verified production Worker, DB binding and wrangler config', () => {
    process.env.XID_PRODUCTION_DB_BINDING = 'other-db'
    process.env.XID_PRODUCTION_WORKER_FILTER = 'other-worker'

    expect(dbBinding).toBe('DB')
    expect(workerFilter).toBe('@xid-kit/server')
    expect(productionD1Args('SELECT 1')).toEqual([
      '--filter',
      '@xid-kit/server',
      'exec',
      'wrangler',
      'd1',
      'execute',
      'DB',
      '--remote',
      '--command',
      'SELECT 1',
      '--json',
      ...verifiedWranglerConfigArgs(),
    ])
    expect(verifiedWranglerConfigArgs()).toEqual(['--config', VERIFIED_WRANGLER_CONFIG_PATH])
  })

  it('passes only the fixed command arguments to the injected runner', async () => {
    let captured
    await expect(
      d1('SELECT 1', 'test D1 command', {
        runCommand: async (command, args) => {
          captured = { command, args }
          return '[{"success":true,"results":[]}]'
        },
      }),
    ).resolves.toEqual([])

    expect(captured).toEqual({ command: 'pnpm', args: productionD1Args('SELECT 1') })
  })

  it('retries a transient Cloudflare D1 authorization response', async () => {
    let attempts = 0
    await expect(
      d1('SELECT 1', 'retry D1 command', {
        runCommand: async () => {
          attempts += 1
          if (attempts === 1) {
            throw new Error('Cloudflare API failed: not authorized [code: 7403]')
          }
          return '[{"success":true,"results":[{"ok":1}]}]'
        },
      }),
    ).resolves.toEqual([{ ok: 1 }])
    expect(attempts).toBe(2)
  })

  it('does not retry an unrelated D1 failure', async () => {
    let attempts = 0
    await expect(
      d1('SELECT 1', 'failed D1 command', {
        runCommand: async () => {
          attempts += 1
          throw new Error('D1 query failed')
        },
      }),
    ).rejects.toThrow('D1 query failed')
    expect(attempts).toBe(1)
  })
})
