// Lotsa production bootstrap closes public account creation (global, Magic Link, Email OTP)
// while existing-user Magic Link and Email OTP login stay on. See docs/deployment/lotsa-target.md.
// The host must also resolve the single tenant: an unresolved multi_tenant root answers
// passkeyEntry.identifierRequired true and mints a guest capability, so both fail here.
export function defaultAuthConfigOk(json) {
  return (
    json?.resolution?.status === 'ready' &&
    json?.guest === null &&
    json?.passkeyEntry?.identifierRequired === false &&
    json?.passkeyEntry?.reregistrationRequired === false &&
    json?.identifierMode === 'email' &&
    json?.requireVerifiedEmail === true &&
    Array.isArray(json?.allowedEmailDomains) &&
    json.allowedEmailDomains.length === 0 &&
    Array.isArray(json?.blockedEmailDomains) &&
    json.blockedEmailDomains.length === 0 &&
    json?.forceSso === false &&
    json?.allowUserCreation === false &&
    json?.allowExistingUserLogin === true &&
    json?.profileFields?.email === 'required' &&
    json?.profileFields?.username === 'hidden' &&
    json?.profileFields?.phone === 'hidden' &&
    json?.profileFields?.name === 'hidden' &&
    json?.profileFields?.givenName === 'hidden' &&
    json?.profileFields?.familyName === 'hidden' &&
    json?.methods?.magicLink?.enabled === true &&
    json?.methods?.magicLink?.allowLogin === true &&
    json?.methods?.magicLink?.allowUserCreation === false &&
    json?.methods?.emailOtp?.enabled === true &&
    json?.methods?.emailOtp?.allowLogin === true &&
    json?.methods?.emailOtp?.allowUserCreation === false &&
    json?.methods?.password?.enabled === false &&
    json?.methods?.password?.allowLogin === false &&
    json?.methods?.password?.allowUserCreation === false &&
    json?.methods?.whatsappOtp?.enabled === false &&
    json?.methods?.whatsappOtp?.allowLogin === false &&
    json?.methods?.whatsappOtp?.allowUserCreation === false &&
    json?.methods?.smsOtp?.enabled === false &&
    json?.methods?.smsOtp?.allowLogin === false &&
    json?.methods?.smsOtp?.allowUserCreation === false &&
    json?.methods?.passkey?.enabled === false &&
    json?.methods?.passkey?.allowLogin === false &&
    json?.methods?.passkey?.allowUserCreation === false &&
    json?.methods?.enterpriseSso?.enabled === false &&
    json?.methods?.enterpriseSso?.allowLogin === false &&
    json?.methods?.enterpriseSso?.allowJitUserCreation === false &&
    json?.methods?.enterpriseSso?.domainDiscovery === false &&
    Array.isArray(json?.socialProviders) &&
    json.socialProviders.length === 0
  )
}
