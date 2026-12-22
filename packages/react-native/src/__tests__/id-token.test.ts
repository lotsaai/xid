import { beforeAll, describe, expect, it, vi } from 'vitest'

import { NativeIdTokenError, verifyNativeIdToken } from '../id-token'
import { makeMlDsaKey, mintToken, type TestKey } from '../../../core/src/__tests__/xid-jwt-fixture'

const CLIENT_ID = 'client_native'
const KID = 'kid_native'

let key: TestKey

beforeAll(async () => {
  key = await makeMlDsaKey(KID)
})

async function mintIdToken(issuer: string, claims: Record<string, unknown> = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  return mintToken(
    key,
    {
      iss: issuer,
      sub: 'user_native',
      aud: CLIENT_ID,
      exp: now + 3600,
      iat: now,
      nonce: 'nonce_expected',
      ...claims,
    },
    'JWT',
  )
}

function jwksFetcher(): typeof fetch {
  return vi.fn(async (request) => {
    const url = new URL(String(request))
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json({ issuer: url.origin, jwks_uri: `${url.origin}/jwks` })
    }
    return Response.json({ keys: [key.publicJwk] })
  })
}

describe('verifyNativeIdToken', () => {
  it('verifies the signature and exact authorization nonce', async () => {
    const issuer = 'https://native-nonce.xid.dev'
    const idToken = await mintIdToken(issuer)

    await expect(
      verifyNativeIdToken(idToken, {
        issuer,
        clientId: CLIENT_ID,
        expectedNonce: 'nonce_expected',
        fetcher: jwksFetcher(),
      }),
    ).resolves.toMatchObject({
      iss: issuer,
      sub: 'user_native',
      aud: CLIENT_ID,
      nonce: 'nonce_expected',
    })
  })

  it('rejects a nonce mismatch or a missing nonce', async () => {
    const issuer = 'https://native-nonce-rejection.xid.dev'
    const mismatched = await mintIdToken(issuer)
    const missing = await mintIdToken(issuer, { nonce: undefined })
    const fetcher = jwksFetcher()

    await expect(
      verifyNativeIdToken(mismatched, {
        issuer,
        clientId: CLIENT_ID,
        expectedNonce: 'nonce_other',
        fetcher,
      }),
    ).rejects.toMatchObject({ kind: 'invalid', reason: 'nonce_mismatch' })
    await expect(
      verifyNativeIdToken(missing, {
        issuer,
        clientId: CLIENT_ID,
        expectedNonce: 'nonce_expected',
        fetcher,
      }),
    ).rejects.toMatchObject({ kind: 'invalid', reason: 'nonce_mismatch' })
  })

  it('requires azp when the ID token has multiple audiences', async () => {
    const issuer = 'https://native-azp.xid.dev'
    const withoutAzp = await mintIdToken(issuer, {
      aud: [CLIENT_ID, 'other_client'],
    })
    const withAzp = await mintIdToken(issuer, {
      aud: [CLIENT_ID, 'other_client'],
      azp: CLIENT_ID,
    })
    const fetcher = jwksFetcher()

    await expect(
      verifyNativeIdToken(withoutAzp, {
        issuer,
        clientId: CLIENT_ID,
        expectedNonce: 'nonce_expected',
        fetcher,
      }),
    ).rejects.toMatchObject({ kind: 'invalid', reason: 'azp_mismatch' })
    await expect(
      verifyNativeIdToken(withAzp, {
        issuer,
        clientId: CLIENT_ID,
        expectedNonce: 'nonce_expected',
        fetcher,
      }),
    ).resolves.toMatchObject({ azp: CLIENT_ID })
  })

  it('classifies unreachable trust material as unavailable and bad tokens as invalid', async () => {
    const issuer = 'https://native-failure-kinds.xid.dev'
    const idToken = await mintIdToken(issuer)
    const offline: typeof fetch = async () => {
      throw new TypeError('Network request failed')
    }

    const unavailable = await verifyNativeIdToken(idToken, {
      issuer,
      clientId: CLIENT_ID,
      fetcher: offline,
    }).catch((error: unknown) => error)
    expect(unavailable).toBeInstanceOf(NativeIdTokenError)
    expect(unavailable).toMatchObject({ kind: 'unavailable', reason: 'key_resolution' })
    expect((unavailable as Error).cause).toBeInstanceOf(TypeError)

    const fetcher = jwksFetcher()
    const otherKey = await makeMlDsaKey('kid_other')
    const now = Math.floor(Date.now() / 1000)
    const claims = { iss: issuer, sub: 'user_native', aud: CLIENT_ID, iat: now, exp: now + 60 }
    await expect(
      verifyNativeIdToken(await mintToken(otherKey, claims, 'JWT'), {
        issuer,
        clientId: CLIENT_ID,
        fetcher,
      }),
    ).rejects.toMatchObject({ kind: 'unavailable', reason: 'unknown_kid' })
    await expect(
      verifyNativeIdToken(await mintIdToken(issuer, { iat: now - 7200, exp: now - 3600 }), {
        issuer,
        clientId: CLIENT_ID,
        fetcher,
      }),
    ).rejects.toMatchObject({ kind: 'invalid', reason: 'expired' })
    await expect(
      verifyNativeIdToken(await mintIdToken(issuer, { aud: 'other_client' }), {
        issuer,
        clientId: CLIENT_ID,
        fetcher,
      }),
    ).rejects.toMatchObject({ kind: 'invalid', reason: 'audience_mismatch' })
  })
})
