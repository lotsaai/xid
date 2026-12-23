import { describe, expect, it } from 'vitest'
import { defaultAuthConfigOk } from './harness/hosted-auth-config-checks.mjs'

const off = { enabled: false, allowLogin: false, allowUserCreation: false }

function closedConfig() {
  return {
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
    profileFields: {
      email: 'required',
      username: 'hidden',
      phone: 'hidden',
      name: 'hidden',
      givenName: 'hidden',
      familyName: 'hidden',
    },
    methods: {
      magicLink: { enabled: true, allowLogin: true, allowUserCreation: false },
      emailOtp: { enabled: true, allowLogin: true, allowUserCreation: false },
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
}

describe('Lotsa production /auth/config default', () => {
  it('accepts closed public creation with existing-user Magic Link and Email OTP login', () => {
    expect(defaultAuthConfigOk(closedConfig())).toBe(true)
  })

  it.each([
    ['global creation open', (c) => (c.allowUserCreation = true)],
    ['Magic Link creation open', (c) => (c.methods.magicLink.allowUserCreation = true)],
    ['Email OTP creation open', (c) => (c.methods.emailOtp.allowUserCreation = true)],
    ['existing-user login closed', (c) => (c.allowExistingUserLogin = false)],
    ['Magic Link login closed', (c) => (c.methods.magicLink.allowLogin = false)],
    ['Email OTP login closed', (c) => (c.methods.emailOtp.allowLogin = false)],
    ['Email OTP disabled', (c) => (c.methods.emailOtp.enabled = false)],
    [
      'unresolved multi_tenant root (identifier required)',
      (c) => (c.passkeyEntry.identifierRequired = true),
    ],
    ['root guest capability minted', (c) => (c.guest = { capabilityToken: 'opaque' })],
    ['guest field missing', (c) => delete c.guest],
    ['passkeyEntry missing', (c) => delete c.passkeyEntry],
    ['custom-domain passkey reregistration', (c) => (c.passkeyEntry.reregistrationRequired = true)],
    [
      'ambiguous resolution',
      (c) => (c.resolution = { status: 'ambiguous', matchedBy: 'email', matches: [] }),
    ],
  ])('rejects %s', (_name, mutate) => {
    const config = closedConfig()
    mutate(config)
    expect(defaultAuthConfigOk(config)).toBe(false)
  })
})
