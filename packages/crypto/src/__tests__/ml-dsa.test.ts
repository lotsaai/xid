import { afterEach, describe, expect, it, vi } from 'vitest'

import { base64UrlDecode, base64UrlDecodeToString } from '../base64url'
import { toBufferSource } from '../buffer-source'
import {
  generateMlDsaSigningKey,
  loadMlDsaSigningKey,
  mlDsaPublicJwk,
  signMlDsaJwt,
} from '../ml-dsa'

const ML_DSA_65_PUBLIC_KEY_BYTES = 1952
const ML_DSA_65_SIGNATURE_BYTES = 3309

function randomKek(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32))
}

async function generated(kek: Uint8Array) {
  const result = await generateMlDsaSigningKey({ kid: 'pq_test', kekRaw: kek, kekVersion: 1 })
  if (!result.ok) throw new Error('test runtime must support ML-DSA-65')
  return result.value
}

function notSupported(): never {
  throw new DOMException('Unrecognized algorithm', 'NotSupportedError')
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('generateMlDsaSigningKey', () => {
  it('stores an RFC 9964 AKP public key and only an envelope-encrypted private key', async () => {
    const material = await generated(randomKek())

    expect(material.status).toBe('next')
    expect(Object.keys(material.publicKeyJwk).sort()).toEqual(['alg', 'kty', 'pub'])
    expect(material.publicKeyJwk).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65' })
    expect(base64UrlDecode(mlDsaPublicJwk(material).pub).byteLength).toBe(
      ML_DSA_65_PUBLIC_KEY_BYTES,
    )
    expect(material.encryptedPrivateKey.kekVersion).toBe(1)
    expect(JSON.stringify(material.publicKeyJwk)).not.toContain('priv')
  })

  it('returns unsupported when the runtime has no native ML-DSA-65', async () => {
    vi.spyOn(crypto.subtle, 'generateKey').mockImplementation(notSupported)

    const result = await generateMlDsaSigningKey({
      kid: 'pq_x',
      kekRaw: randomKek(),
      kekVersion: 1,
    })

    expect(result).toEqual({ ok: false, error: { code: 'unsupported' } })
  })

  it('zeroes the exported PKCS8 even when envelope encryption fails', async () => {
    const original = crypto.subtle.exportKey.bind(crypto.subtle)
    let exported: ArrayBuffer | undefined
    vi.spyOn(crypto.subtle, 'exportKey').mockImplementation((async (
      ...args: Parameters<typeof original>
    ) => {
      const out = await original(...args)
      if (args[0] === 'pkcs8') exported = out as ArrayBuffer
      return out
    }) as typeof original)

    // A 5-byte KEK makes AES-GCM importKey throw, simulating an envelope-encryption failure.
    await expect(
      generateMlDsaSigningKey({ kid: 'pq_x', kekRaw: new Uint8Array(5), kekVersion: 1 }),
    ).rejects.toThrow()
    expect(exported?.byteLength).toBeGreaterThan(0)
    expect(new Uint8Array(exported ?? new ArrayBuffer(1)).every((b) => b === 0)).toBe(true)
  })
})

describe('loadMlDsaSigningKey + signMlDsaJwt', () => {
  it('signs a JWS that verifies against the published AKP JWK only', async () => {
    const kek = randomKek()
    const material = await generated(kek)
    const loaded = await loadMlDsaSigningKey(material.encryptedPrivateKey, kek)
    if (!loaded.ok) throw new Error('load failed')

    const token = await signMlDsaJwt(
      { kid: 'pq_test', typ: 'at+jwt', payload: { sub: 'client-1', aud: 'https://api' } },
      loaded.value,
    )
    const [h, p, s] = token.split('.') as [string, string, string]
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      mlDsaPublicJwk(material),
      { name: 'ML-DSA-65' },
      false,
      ['verify'],
    )
    const signature = base64UrlDecode(s)
    const valid = await crypto.subtle.verify(
      { name: 'ML-DSA-65' },
      publicKey,
      toBufferSource(signature),
      new TextEncoder().encode(`${h}.${p}`),
    )

    expect(loaded.value.extractable).toBe(false)
    expect(JSON.parse(base64UrlDecodeToString(h))).toEqual({
      alg: 'ML-DSA-65',
      kid: 'pq_test',
      typ: 'at+jwt',
    })
    expect(signature.byteLength).toBe(ML_DSA_65_SIGNATURE_BYTES)
    expect(valid).toBe(true)
  })

  it('throws instead of reporting unsupported when the ciphertext was tampered with', async () => {
    const kek = randomKek()
    const material = await generated(kek)
    const tampered = { ...material.encryptedPrivateKey, tag: new Uint8Array(16) }

    await expect(loadMlDsaSigningKey(tampered, kek)).rejects.toThrow()
  })

  it('returns unsupported when the runtime cannot import ML-DSA-65', async () => {
    const kek = randomKek()
    const material = await generated(kek)
    const original = crypto.subtle.importKey.bind(crypto.subtle)
    vi.spyOn(crypto.subtle, 'importKey').mockImplementation(((
      ...args: Parameters<typeof original>
    ) =>
      (args[2] as { name?: string }).name === 'ML-DSA-65'
        ? notSupported()
        : original(...args)) as typeof original)

    await expect(loadMlDsaSigningKey(material.encryptedPrivateKey, kek)).resolves.toEqual({
      ok: false,
      error: { code: 'unsupported' },
    })
  })

  it('zeroes the decrypted PKCS8 when import fails for another reason', async () => {
    const kek = randomKek()
    const material = await generated(kek)
    const original = crypto.subtle.importKey.bind(crypto.subtle)
    let plaintext: Uint8Array | undefined
    vi.spyOn(crypto.subtle, 'importKey').mockImplementation(((
      ...args: Parameters<typeof original>
    ) => {
      if ((args[2] as { name?: string }).name !== 'ML-DSA-65') return original(...args)
      const source = args[1] as ArrayBufferView
      plaintext = new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      throw new DOMException('bad key', 'DataError')
    }) as typeof original)

    await expect(loadMlDsaSigningKey(material.encryptedPrivateKey, kek)).rejects.toThrow('bad key')
    expect(plaintext?.byteLength).toBeGreaterThan(0)
    expect(plaintext?.every((b) => b === 0)).toBe(true)
  })
})
