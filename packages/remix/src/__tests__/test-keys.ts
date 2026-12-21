import { mintToken, type TestKey } from '../../../core/src/__tests__/xid-jwt-fixture'
export { makeMlDsaKey } from '../../../core/src/__tests__/xid-jwt-fixture'

export async function mintAccessToken(
  key: TestKey,
  overrides: Record<string, unknown> = {},
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000)
  return mintToken(key, {
    iss: 'https://test.xid.dev',
    sub: 'user_test',
    aud: 'client_test',
    azp: 'client_test',
    sid: 'sess_test',
    exp: nowSec + 3600,
    iat: nowSec - 5,
    nbf: nowSec - 5,
    jti: 'jti_test',
    scope: 'openid',
    client_id: 'client_test',
    tenant_id: 'tenant_1',
    ...overrides,
  })
}

export async function mintExpiredToken(key: TestKey): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000)
  return mintAccessToken(key, { exp: nowSec - 120, iat: nowSec - 3720, nbf: nowSec - 3720 })
}
