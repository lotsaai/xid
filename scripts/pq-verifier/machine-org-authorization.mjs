import * as v from 'valibot'

const identifier = v.pipe(v.string(), v.minLength(1))
const orgId = v.pipe(v.string(), v.regex(/^[A-Za-z0-9_-]{1,128}(?![\s\S])/))
const policy = v.object({
  issuer: identifier,
  tenantId: identifier,
  bindings: v.array(v.strictTuple([identifier, orgId])),
})
const machineIdentity = v.object({
  issuer: identifier,
  tenantId: identifier,
  clientId: identifier,
  claimedOrgIds: v.optional(v.array(orgId)),
})

/** Evaluate policy only after an authenticator has verified the machine identity. */
export function createMachineOrgAuthorizer(config) {
  const { issuer, tenantId, bindings } = v.parse(policy, config)
  const grants = new Map(bindings)
  if (grants.size !== bindings.length) throw new Error('Duplicate client binding')

  return (verifiedIdentity, requestedOrgId) => {
    const identity = v.safeParse(machineIdentity, verifiedIdentity)
    if (!identity.success || !v.is(orgId, requestedOrgId)) return false
    const machine = identity.output
    return (
      machine.issuer === issuer &&
      machine.tenantId === tenantId &&
      grants.get(machine.clientId) === requestedOrgId &&
      (machine.claimedOrgIds ?? []).every((claimedOrgId) => claimedOrgId === requestedOrgId)
    )
  }
}
