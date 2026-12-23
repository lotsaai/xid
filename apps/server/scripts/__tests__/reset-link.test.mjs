import { describe, expect, it } from 'vitest'
import { localSmokeOrigin, parseDeliveredResetLink } from '../../tests/smoke/harness/reset-link.mjs'

const origin = 'http://localhost:43123'
const token = 'aGVhZGVy.cGF5bG9hZA.c2ln-_'

function messageOf(fn) {
  try {
    fn()
  } catch (error) {
    return error.message
  }
  return ''
}

describe('localSmokeOrigin', () => {
  it.each([
    ['standalone default', 'http://localhost:5173', 'http://localhost:5173'],
    ['isolated runner', origin, origin],
    ['trailing slash', `${origin}/`, origin],
    ['IPv4 loopback', 'http://127.0.0.1:43123', 'http://127.0.0.1:43123'],
    ['IPv6 loopback', 'http://[::1]:43123', 'http://[::1]:43123'],
  ])('accepts %s', (_, value, expected) => {
    expect(localSmokeOrigin(value)).toBe(expected)
  })

  it.each([
    ['remote host', 'http://example.invalid:443'],
    ['remote https', 'https://example.invalid'],
    ['https loopback', 'https://localhost:43123'],
    ['implicit port', 'http://localhost'],
    ['default port spelled out', 'http://localhost:80'],
    ['credentials', 'http://u:p@localhost:43123'],
    ['empty credentials', 'http://@localhost:43123'],
    ['path', `${origin}/base`],
    ['query', `${origin}/?x=1`],
    ['bare query', `${origin}?`],
    ['bare fragment', `${origin}#`],
    ['fragment', `${origin}/#x`],
    ['not a URL', 'localhost:43123'],
  ])('rejects %s', (_, value) => {
    expect(messageOf(() => localSmokeOrigin(value))).toMatch(/^XID_L3_BASE_URL /)
  })
})

describe('parseDeliveredResetLink', () => {
  it('accepts the delivered link on the configured origin', () => {
    expect(parseDeliveredResetLink(`${origin}/reset-password#token=${token}`, origin)).toEqual({
      path: `/reset-password?locale=en#token=${token}`,
      token,
    })
  })

  it.each([
    ['credentials', `http://u:p@localhost:43123/reset-password#token=${token}`],
    ['empty credentials', `http://@localhost:43123/reset-password#token=${token}`],
    ['loopback IP host', `http://127.0.0.1:43123/reset-password#token=${token}`],
    ['other port', `http://localhost:43124/reset-password#token=${token}`],
    ['https scheme', `https://localhost:43123/reset-password#token=${token}`],
    ['path', `${origin}/reset-password/x#token=${token}`],
    ['query', `${origin}/reset-password?x=1#token=${token}`],
    ['bare query', `${origin}/reset-password?#token=${token}`],
    ['extra fragment key', `${origin}/reset-password#token=${token}&next=/`],
    ['trailing ampersand', `${origin}/reset-password#token=${token}&`],
    ['leading fragment key', `${origin}/reset-password#x=1&token=${token}`],
    ['duplicate token', `${origin}/reset-password#token=${token}&token=${token}`],
    ['nested fragment', `${origin}/reset-password#token=${token}#x`],
    ['encoded token', `${origin}/reset-password#token=${token.replace('.', '%2E')}`],
    ['empty token', `${origin}/reset-password#token=`],
    ['non-JWS token', `${origin}/reset-password#token=abc`],
    ['missing fragment', `${origin}/reset-password`],
    ['not a URL', 'not a url'],
  ])('rejects %s without echoing the token', (_, link) => {
    const message = messageOf(() => parseDeliveredResetLink(link, origin))
    expect(message).toMatch(/^delivered reset link /)
    expect(message).not.toContain(token)
  })
})
