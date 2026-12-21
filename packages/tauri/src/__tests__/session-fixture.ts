import { makeMlDsaKey, mintToken } from '../../../core/src/__tests__/xid-jwt-fixture'

export const ISSUER = 'https://xid.dev'
export const CLIENT_ID = 'client_test'
const key = await makeMlDsaKey('tauri-fixture')
export const CLAIMS = {
  iss: ISSUER,
  aud: CLIENT_ID,
  azp: CLIENT_ID,
  client_id: CLIENT_ID,
  sub: 'tauri_user',
  exp: 1_003_600,
  iat: 1_000_000,
  nbf: 1_000_000,
  tenant_id: 'tenant',
  jti: 'tauri_jti',
  scope: 'openid',
}
export const TOKEN = await mintToken(key, CLAIMS)

export function makeTokenFetcher(
  accessToken = TOKEN,
  unexpectedRefreshToken: string | null = null,
  expiresIn = 3600,
): typeof fetch {
  return async (input) => {
    const url = new URL(String(input))
    if (url.origin !== ISSUER) throw new Error('Unexpected issuer')
    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        return Response.json({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks` })
      case '/jwks':
        return Response.json({ keys: [key.publicJwk] })
      case '/token':
        return Response.json({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: expiresIn,
          ...(unexpectedRefreshToken ? { refresh_token: unexpectedRefreshToken } : {}),
        })
      default:
        throw new Error(`Unexpected path: ${url.pathname}`)
    }
  }
}
