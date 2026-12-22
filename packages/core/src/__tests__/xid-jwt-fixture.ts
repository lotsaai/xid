import { base64UrlEncode, base64UrlEncodeString } from '@xid-kit/crypto'
import type { XidPublicJwk } from '../xid-jwt'

export async function makeMlDsaKey(kid: string) {
  const pair = (await crypto.subtle.generateKey('ML-DSA-65', true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
  const exported = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const publicJwk = { ...exported, kid, use: 'sig' } as unknown as XidPublicJwk
  return { kid, signingKey: pair.privateKey, publicKey: pair.publicKey, publicJwk }
}

export async function mintToken(
  key: { kid: string; signingKey: CryptoKey },
  payload: Record<string, unknown>,
  typ = 'at+jwt',
  header: Record<string, unknown> = {},
): Promise<string> {
  const input = `${base64UrlEncodeString(JSON.stringify({ alg: 'ML-DSA-65', kid: key.kid, typ, ...header }))}.${base64UrlEncodeString(JSON.stringify(payload))}`
  const signature = await crypto.subtle.sign(
    'ML-DSA-65',
    key.signingKey,
    new TextEncoder().encode(input),
  )
  return `${input}.${base64UrlEncode(new Uint8Array(signature))}`
}

export type TestKey = Awaited<ReturnType<typeof makeMlDsaKey>>

export async function mintClassicalToken(
  alg: 'ES256' | 'ES384',
  claims: Record<string, unknown>,
  typ: 'JWT' | 'at+jwt',
) {
  const params = { name: 'ECDSA', namedCurve: alg === 'ES256' ? 'P-256' : 'P-384' }
  const pair = (await crypto.subtle.generateKey(params, true, ['sign', 'verify'])) as CryptoKeyPair
  const kid = `kid_${alg}`
  const publicJwk = {
    ...(await crypto.subtle.exportKey('jwk', pair.publicKey)),
    kid,
    alg,
    use: 'sig',
  }
  const input = `${base64UrlEncodeString(JSON.stringify({ alg, kid, typ }))}.${base64UrlEncodeString(JSON.stringify(claims))}`
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: alg === 'ES256' ? 'SHA-256' : 'SHA-384' },
    pair.privateKey,
    new TextEncoder().encode(input),
  )
  return { publicJwk, token: `${input}.${base64UrlEncode(new Uint8Array(signature))}` }
}
