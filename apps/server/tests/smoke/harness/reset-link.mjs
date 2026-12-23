const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

// The configured base URL is the exact origin the server mints reset links for, so it must already
// be canonical: http, a loopback host, an explicit port and nothing after it (not even a bare '?').
export function localSmokeOrigin(value) {
  let url
  try {
    url = new URL(value)
  } catch {
    throw new Error('XID_L3_BASE_URL is not a valid URL')
  }
  if (
    url.protocol !== 'http:' ||
    !LOCAL_HOSTS.has(url.hostname) ||
    url.port === '' ||
    (value !== url.origin && value !== `${url.origin}/`)
  ) {
    throw new Error(
      'XID_L3_BASE_URL must be http://<localhost|127.0.0.1|[::1]>:<port> with no credentials, path, query or fragment',
    )
  }
  return url.origin
}

const RESET_PATH = '/reset-password'
const TOKEN_FRAGMENT = '#token='
const JWS_COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/

// Messages name the failed check only: the link, its fragment and the token never reach output.
// The raw link is compared, not a URLSearchParams view, so '&' suffixes or a bare '?' cannot hide.
export function parseDeliveredResetLink(link, origin) {
  let url
  try {
    url = new URL(link)
  } catch {
    throw new Error('delivered reset link is not a valid URL')
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error('delivered reset link carries credentials')
  }
  if (url.origin !== origin) throw new Error('delivered reset link has unexpected origin')
  if (url.pathname !== RESET_PATH) throw new Error('delivered reset link has unexpected path')
  const base = `${origin}${RESET_PATH}`
  if (!link.startsWith(base)) throw new Error('delivered reset link is not canonical')
  const rest = link.slice(base.length)
  if (rest.startsWith('?')) throw new Error('delivered reset link has a query')
  const token = rest.startsWith(TOKEN_FRAGMENT) ? rest.slice(TOKEN_FRAGMENT.length) : ''
  if (!JWS_COMPACT.test(token)) throw new Error('delivered reset link fragment is malformed')
  return { path: `${RESET_PATH}?locale=en${TOKEN_FRAGMENT}${token}`, token }
}
