// ML-DSA-65 (FIPS 204) instance signing keys and JWS: native runtime Web Crypto only, no
// third-party implementation. Returns unsupported when the runtime lacks it so the caller fails
// closed; the JWK shape follows RFC 9964 AKP.

import type {
  EnvelopeEncryptedKey,
  PqSigningAlg,
  PqSigningKeyMaterial,
  Result,
} from '@xid-kit/types'

import { base64UrlEncode, base64UrlEncodeString } from './base64url'
import { toBufferSource } from './buffer-source'
import { envelopeDecrypt, envelopeEncrypt } from './envelope'
import type { JwtClaims } from './jwt'

const encoder = new TextEncoder()
// The crypto package has only a type dependency on @xid-kit/types, so the constant is declared here
// and the type annotation keeps it in sync.
const PQ_SIGNING_ALG: PqSigningAlg = 'ML-DSA-65'
const ML_DSA_ALGORITHM = { name: PQ_SIGNING_ALG } as const

export type MlDsaUnsupported = { code: 'unsupported' }

export type MlDsaPublicJwk = {
  kty: 'AKP'
  alg: typeof PQ_SIGNING_ALG
  pub: string
  kid: string
  use: 'sig'
}

// Only NotSupportedError means "the runtime lacks this algorithm"; other errors (corrupt
// ciphertext, etc.) propagate.
function isNotSupported(error: unknown): boolean {
  return error instanceof Error && error.name === 'NotSupportedError'
}

async function guardSupport<T>(op: () => Promise<T>): Promise<Result<T, MlDsaUnsupported>> {
  try {
    return { ok: true, value: await op() }
  } catch (error) {
    if (isNotSupported(error)) return { ok: false, error: { code: 'unsupported' } }
    throw error
  }
}

export function mlDsaPublicJwk(
  material: Pick<PqSigningKeyMaterial, 'kid' | 'publicKeyJwk'>,
): MlDsaPublicJwk {
  const pub = material.publicKeyJwk['pub' as keyof JsonWebKey]
  if (typeof pub !== 'string' || pub === '') throw new Error('ML-DSA public JWK missing pub')
  return { kty: 'AKP', alg: PQ_SIGNING_ALG, pub, kid: material.kid, use: 'sig' }
}

// Generate extractable -> envelope-encrypt PKCS8 -> zero the plaintext; the public key keeps only
// the required AKP members.
export async function generateMlDsaSigningKey(options: {
  kid: string
  kekRaw: Uint8Array
  kekVersion: number
}): Promise<Result<PqSigningKeyMaterial, MlDsaUnsupported>> {
  const generated = await guardSupport(
    async () =>
      (await crypto.subtle.generateKey(ML_DSA_ALGORITHM, true, [
        'sign',
        'verify',
      ])) as CryptoKeyPair,
  )
  if (!generated.ok) return generated
  const pair = generated.value
  const jwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey
  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer,
  )
  const blob = await envelopeEncrypt(pkcs8, options.kekRaw, options.kekVersion).finally(() =>
    pkcs8.fill(0),
  )
  const publicKeyJwk = mlDsaPublicJwk({ kid: options.kid, publicKeyJwk: jwk })
  return {
    ok: true,
    value: {
      kid: options.kid,
      status: 'next',
      publicKeyJwk: {
        kty: publicKeyJwk.kty,
        alg: publicKeyJwk.alg,
        pub: publicKeyJwk.pub,
      } as JsonWebKey,
      encryptedPrivateKey: { ...blob, kid: options.kid },
    },
  }
}

export async function loadMlDsaSigningKey(
  encrypted: Omit<EnvelopeEncryptedKey, 'alg'>,
  kekRaw: Uint8Array,
): Promise<Result<CryptoKey, MlDsaUnsupported>> {
  const pkcs8 = await envelopeDecrypt(encrypted, kekRaw)
  try {
    return await guardSupport(() =>
      crypto.subtle.importKey('pkcs8', toBufferSource(pkcs8), ML_DSA_ALGORITHM, false, ['sign']),
    )
  } finally {
    pkcs8.fill(0)
  }
}

export async function signMlDsaJwt(
  input: { kid: string; typ: string; payload: JwtClaims },
  signingKey: CryptoKey,
): Promise<string> {
  const header = { alg: PQ_SIGNING_ALG, kid: input.kid, typ: input.typ }
  const signingInput = `${base64UrlEncodeString(JSON.stringify(header))}.${base64UrlEncodeString(
    JSON.stringify(input.payload),
  )}`
  const signature = new Uint8Array(
    await crypto.subtle.sign(ML_DSA_ALGORITHM, signingKey, encoder.encode(signingInput)),
  )
  return `${signingInput}.${base64UrlEncode(signature)}`
}
