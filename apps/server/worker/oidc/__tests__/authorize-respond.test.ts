import { describe, it, expect } from 'vitest'
import { Hono } from 'hono'

import {
  AUTHORIZATION_RESPONSE_TYP,
  isJwtResponseMode,
  resolveResponseMode,
  respondToRp,
  signAuthorizationResponseJwt,
} from '../authorize-respond'
import type { XidHonoEnv } from '../../lib/types'
import { loadPqSigner } from '../shared'
import { buildTestTenant, verifyPqJwt } from './helpers'

describe('resolveResponseMode', () => {
  it('defaults the code flow to query and unknown values to query', () => {
    expect(resolveResponseMode(undefined)).toBe('query')
    expect(resolveResponseMode('bogus')).toBe('query')
  })

  it('honors explicit response_mode values and maps jwt to query.jwt for code', () => {
    expect(resolveResponseMode('form_post')).toBe('form_post')
    expect(resolveResponseMode('query.jwt')).toBe('query.jwt')
    expect(resolveResponseMode('form_post.jwt')).toBe('form_post.jwt')
    expect(resolveResponseMode('jwt')).toBe('query.jwt')
  })
})

describe('isJwtResponseMode', () => {
  it('detects JWT response modes', () => {
    expect(isJwtResponseMode('query.jwt')).toBe(true)
    expect(isJwtResponseMode('fragment.jwt')).toBe(true)
    expect(isJwtResponseMode('form_post.jwt')).toBe(true)
    expect(isJwtResponseMode('jwt')).toBe(true)
    expect(isJwtResponseMode('query')).toBe(false)
    expect(isJwtResponseMode('form_post')).toBe(false)
  })
})

describe('respondToRp', () => {
  function makeRespondApp(
    mode: 'query' | 'fragment' | 'form_post' | 'form_post.jwt',
    params: Record<string, string>,
  ) {
    const app = new Hono<XidHonoEnv>()
    app.get('/', (c) =>
      respondToRp(c, {
        redirectUri: 'https://rp.example/cb',
        mode,
        params,
      }),
    )
    return app
  }

  it('redirects with query parameters for query mode', async () => {
    const res = await makeRespondApp('query', { code: 'ac_1', state: 'st_1' }).request('/')
    expect(res.status).toBe(302)
    const location = res.headers.get('location') ?? ''
    expect(location).toContain('code=ac_1')
    expect(location).toContain('state=st_1')
  })

  it('redirects with fragment parameters for fragment mode', async () => {
    const res = await makeRespondApp('fragment', { id_token: 'id_1', state: 'st_1' }).request('/')
    expect(res.status).toBe(302)
    const location = res.headers.get('location') ?? ''
    expect(location).toContain('#id_token=id_1')
  })

  it('returns auto-submitting HTML form for form_post mode', async () => {
    const res = await makeRespondApp('form_post', { code: 'ac_1', state: 'st_1' }).request('/')
    expect(res.status).toBe(200)
    const html = await res.text()
    expect(html).toContain('method="post"')
    expect(html).toContain('name="code"')
    expect(html).toContain('value="ac_1"')
    expect(res.headers.get('cache-control')).toBe('no-store')
  })
})

describe('respondToRp JARM form_post.jwt', () => {
  it('posts only the response parameter', async () => {
    const app = new Hono<XidHonoEnv>()
    app.get('/', (c) =>
      respondToRp(c, {
        redirectUri: 'https://rp.example/cb',
        mode: 'form_post.jwt',
        params: { response: 'a.b.c' },
      }),
    )
    const res = await app.request('/')
    expect(res.status).toBe(200)
    const html = await res.text()
    expect(html).toContain('name="response" value="a.b.c"')
    expect(html).not.toContain('name="code"')
  })
})

describe('signAuthorizationResponseJwt', () => {
  it('signs authorization response params with the active ML-DSA-65 key', async () => {
    const { ctx, kekB64 } = await buildTestTenant()
    const signer = await loadPqSigner(ctx, kekB64)
    if (!signer) throw new Error('no ML-DSA-65 signer')
    const now = Math.floor(Date.now() / 1000)
    const jwt = await signAuthorizationResponseJwt({
      ctx,
      signer,
      clientId: 'cli_app',
      params: { code: 'ac_1', state: 'st_1', iss: 'https://attacker.example', aud: 'other' },
      now,
    })
    const verified = await verifyPqJwt(ctx, jwt)
    expect(verified?.header).toEqual({
      alg: 'ML-DSA-65',
      kid: signer.kid,
      typ: AUTHORIZATION_RESPONSE_TYP,
    })
    expect(verified?.payload).toMatchObject({
      code: 'ac_1',
      state: 'st_1',
      iss: ctx.issuer,
      aud: 'cli_app',
      iat: now,
      exp: now + 60,
    })
    expect(verified?.header['kid']).not.toBe(ctx.signingKeys.activeKid)
  })
})
