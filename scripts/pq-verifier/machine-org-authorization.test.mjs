import assert from 'node:assert/strict'
import test from 'node:test'
import { createMachineOrgAuthorizer } from './machine-org-authorization.mjs'

const machine = {
  issuer: 'https://issuer.example',
  tenantId: 'tenant-a',
  clientId: 'client-a',
}
const policy = {
  issuer: machine.issuer,
  tenantId: machine.tenantId,
  bindings: [
    ['client-a', 'org-a'],
    ['client-b', 'org-b'],
  ],
}

test('allows only explicit grants for verified machines, with no token or algorithm input', () => {
  const authorize = createMachineOrgAuthorizer(policy)
  assert.equal(authorize(machine, 'org-a'), true)
  assert.equal(authorize({ ...machine, clientId: 'client-b' }, 'org-b'), true)
  assert.equal(authorize(machine, 'org-b'), false)
  assert.equal(authorize({ ...machine, clientId: 'unbound' }, 'org-a'), false)
  assert.equal(createMachineOrgAuthorizer({ ...policy, bindings: [] })(machine, 'org-a'), false)
})

test('colliding client and org IDs do not carry grants between issuers or tenants', () => {
  const authorize = createMachineOrgAuthorizer(policy)
  assert.equal(authorize({ ...machine, issuer: 'https://other.example' }, 'org-a'), false)
  assert.equal(authorize({ ...machine, tenantId: 'tenant-b' }, 'org-a'), false)
  assert.equal(authorize({ ...machine, tenantId: undefined }, 'org-a'), false)
  assert.equal(authorize({ ...machine, issuer: undefined }, 'org-a'), false)
})

test('org claims only corroborate a grant and never grant or redirect access', () => {
  const authorize = createMachineOrgAuthorizer(policy)
  const withClaims = (claimedOrgIds) => ({ ...machine, claimedOrgIds })
  assert.equal(authorize(withClaims(['org-a', 'org-a']), 'org-a'), true)
  assert.equal(authorize(withClaims(['org-b']), 'org-b'), false)
  assert.equal(authorize(withClaims(['org-a', 'org-b']), 'org-a'), false)
  assert.equal(authorize({ ...withClaims(['org-a']), clientId: 'unbound' }, 'org-a'), false)
  assert.equal(authorize(withClaims('org-a'), 'org-a'), false)
  assert.equal(authorize(undefined, 'org-a'), false)
})

test('ambiguous policy does not start', () => {
  assert.throws(
    () =>
      createMachineOrgAuthorizer({
        ...policy,
        bindings: [
          ['client-a', 'org-a'],
          ['client-a', 'org-b'],
        ],
      }),
    /Duplicate client binding/,
  )
})
