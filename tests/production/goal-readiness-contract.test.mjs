import { describe, expect, it } from 'vitest'
import {
  CLOUDFLARE_SECURITY_RULES_GAP,
  cloudflareSecurityRulesReadinessGaps,
  DEFAULT_AUTH_CONFIG_GAP,
  defaultAuthConfigReadiness,
  remoteD1MigrationReadinessGaps,
  TURNSTILE_PUBLIC_KEY_GAP,
  TURNSTILE_SECRET_GAP,
  turnstileReadinessGaps,
} from './harness/goal-readiness-audit.mjs'
import { parsePendingD1Migrations } from '../../apps/server/scripts/production-target.mjs'
import { docsAuthActionsOk, docsLocaleMetadataOk } from './harness/public-doc-html.mjs'

describe('goal readiness production configuration contract', () => {
  it('reports the Turnstile public and secret halves as distinct gaps', () => {
    expect(turnstileReadinessGaps({ turnstileSiteKey: null }, new Set())).toEqual([
      TURNSTILE_PUBLIC_KEY_GAP,
      TURNSTILE_SECRET_GAP,
    ])
    expect(turnstileReadinessGaps({ turnstileSiteKey: 'site-key' }, new Set())).toEqual([
      TURNSTILE_SECRET_GAP,
    ])
    expect(
      turnstileReadinessGaps({ turnstileSiteKey: null }, new Set(['TURNSTILE_SECRET'])),
    ).toEqual([TURNSTILE_PUBLIC_KEY_GAP])
  })

  it('accepts Turnstile only when both configuration halves are present', () => {
    expect(
      turnstileReadinessGaps({ turnstileSiteKey: 'site-key' }, new Set(['TURNSTILE_SECRET'])),
    ).toEqual([])
  })

  it('requires an explicitly reconciled Cloudflare security-rule manifest', () => {
    expect(
      cloudflareSecurityRulesReadinessGaps({
        deploymentState: 'EXTERNAL',
        manifestDigest: 'a'.repeat(64),
      }),
    ).toEqual([`${CLOUDFLARE_SECURITY_RULES_GAP}: deploymentState=EXTERNAL`])
    expect(
      cloudflareSecurityRulesReadinessGaps({
        deploymentState: 'RECONCILED',
        manifestDigest: 'a'.repeat(64),
      }),
    ).toEqual([])
  })

  it('parses Wrangler remote D1 migration output without treating unknown output as applied', () => {
    expect(
      parsePendingD1Migrations(`
\u001b[31mMigrations to be applied:\u001b[0m
│ 0008_control-plane-projects.sql          │
│ 0002_outbound_scim_resources.sql         │
│ 0008_control-plane-projects.sql          │
`),
    ).toEqual(['0002_outbound_scim_resources.sql', '0008_control-plane-projects.sql'])
    expect(parsePendingD1Migrations('✅ No migrations to apply!')).toEqual([])
    expect(() => parsePendingD1Migrations('Resource location: remote')).toThrow(
      'wrangler d1 migrations list output was not recognized',
    )
  })

  it('surfaces every pending production migration as a distinct gap', () => {
    expect(
      remoteD1MigrationReadinessGaps([
        '0002_outbound_scim_resources.sql',
        '0008_control-plane-projects.sql',
      ]),
    ).toEqual([
      'Production D1 migration pending: 0002_outbound_scim_resources.sql',
      'Production D1 migration pending: 0008_control-plane-projects.sql',
    ])
    expect(remoteD1MigrationReadinessGaps([])).toEqual([])
  })

  it('requires localized docs actions, Open Graph, JSON-LD, and llms alternate together', () => {
    const html = `<html lang="zh-Hans"><head>
      <meta content="zh_CN" property="og:locale">
      <link href="https://xid.dev/zh-hans/llms.txt" type="text/plain" rel="alternate">
      <script type="application/ld+json">{"url":"https://xid.dev/zh-hans/scim","inLanguage":"zh-Hans"}</script>
      </head><body>
      <a href="/sign-in?locale=zh-Hans">Sign in</a>
      <a href="/sign-in?intent=sign-up&amp;locale=zh-Hans">Sign up</a>
      </body></html>`

    expect(docsAuthActionsOk(html, 'zh-Hans')).toBe(true)
    expect(
      docsLocaleMetadataOk(html, {
        language: 'zh-Hans',
        ogLocale: 'zh_CN',
        canonicalUrl: 'https://xid.dev/zh-hans/scim',
        llmsIndexUrl: 'https://xid.dev/zh-hans/llms.txt',
      }),
    ).toBe(true)
    expect(
      docsLocaleMetadataOk(html.replace('zh_CN', 'en'), {
        language: 'zh-Hans',
        ogLocale: 'zh_CN',
        canonicalUrl: 'https://xid.dev/zh-hans/scim',
        llmsIndexUrl: 'https://xid.dev/zh-hans/llms.txt',
      }),
    ).toBe(false)
    expect(docsAuthActionsOk(html.replace('intent=sign-up', 'intent=sign-in'), 'zh-Hans')).toBe(
      false,
    )
  })
})

describe('goal readiness default /auth/config gate', () => {
  const off = { enabled: false, allowLogin: false, allowUserCreation: false }
  const login = { enabled: true, allowLogin: true, allowUserCreation: false }
  const hidden = 'hidden'
  const closed = {
    resolution: { status: 'ready' },
    guest: null,
    passkeyEntry: { identifierRequired: false, reregistrationRequired: false },
    identifierMode: 'email',
    requireVerifiedEmail: true,
    allowedEmailDomains: [],
    blockedEmailDomains: [],
    forceSso: false,
    allowUserCreation: false,
    allowExistingUserLogin: true,
    turnstileSiteKey: null,
    profileFields: {
      email: 'required',
      username: hidden,
      phone: hidden,
      name: hidden,
      givenName: hidden,
      familyName: hidden,
    },
    methods: {
      magicLink: login,
      emailOtp: login,
      password: off,
      whatsappOtp: off,
      smsOtp: off,
      passkey: off,
      enterpriseSso: {
        enabled: false,
        allowLogin: false,
        allowJitUserCreation: false,
        domainDiscovery: false,
      },
    },
    socialProviders: [],
  }
  const response = (status, headers = {}) => ({ status, headers: new Headers(headers) })

  it('accepts the closed single-tenant config served by Core', () => {
    expect(defaultAuthConfigReadiness(response(200), JSON.stringify(closed))).toEqual({
      config: closed,
      gaps: [],
    })
  })

  it.each([
    ['public creation open', response(200), { ...closed, allowUserCreation: true }],
    [
      'unresolved multi_tenant root',
      response(200),
      {
        ...closed,
        guest: { capabilityToken: 't' },
        passkeyEntry: { identifierRequired: true, reregistrationRequired: false },
      },
    ],
    ['Site-owned response', response(200, { 'x-xid-route-owner': 'site' }), closed],
    [
      'unfollowed redirect',
      response(302, { location: 'https://evil.example/auth/config' }),
      closed,
    ],
  ])('reports a gap for %s without echoing the response', (_name, res, body) => {
    const { gaps } = defaultAuthConfigReadiness(res, JSON.stringify(body))
    expect(gaps).toEqual([`${DEFAULT_AUTH_CONFIG_GAP}: http=${String(res.status)}`])
    expect(gaps.join()).not.toContain('evil.example')
  })

  it('treats invalid JSON as a gap, not a crash', () => {
    expect(defaultAuthConfigReadiness(response(200), '<html>')).toEqual({
      config: null,
      gaps: [`${DEFAULT_AUTH_CONFIG_GAP}: http=200`],
    })
  })
})
