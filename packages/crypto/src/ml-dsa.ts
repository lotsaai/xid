// ML-DSA-65(FIPS 204)实例签名密钥与 JWS:只走运行时原生 Web Crypto,不引入第三方实现。
// 运行时不支持时返回 unsupported,由调用方 fail closed;JWK 形状遵循 RFC 9964 AKP。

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
// crypto 包对 @xid-kit/types 只有类型依赖,常量就地声明并由类型约束保持一致。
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

// 只有 NotSupportedError 代表"运行时没有该算法";其他异常(密文损坏等)照常抛出。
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

// extractable 生成 -> PKCS8 信封加密 -> 明文清零;公钥只保留 AKP 必需成员。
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
