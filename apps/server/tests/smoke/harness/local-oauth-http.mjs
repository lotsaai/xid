import { expect } from 'vitest'

export function fetchLocal(url, init) {
  const endpoint = new URL(url)
  if (
    endpoint.protocol !== 'http:' ||
    !['localhost', '127.0.0.1'].includes(endpoint.hostname) ||
    endpoint.username ||
    endpoint.password
  ) {
    throw new Error('Resource smoke requires loopback HTTP')
  }
  return fetch(endpoint, { ...init, redirect: 'error', signal: AbortSignal.timeout(10000) })
}

export async function jsonResponse(url, status, init) {
  const response = await fetchLocal(url, init)
  expect(response.status, `${init?.method ?? 'GET'} ${new URL(url).pathname}`).toBe(status)
  return response.json()
}

export function postJson(body) {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }
}

export async function fetchDiscovery(issuer) {
  const metadata = await jsonResponse(`${issuer}/.well-known/openid-configuration`, 200)
  expect(metadata.issuer).toBe(issuer)
  return metadata
}

export function issuerEndpoint(issuer, value) {
  const url = new URL(value)
  expect(url.origin).toBe(issuer)
  return url
}

export function clientCredentialsRequest(client, params) {
  const credentials = Buffer.from(`${client.client_id}:${client.client_secret}`).toString('base64')
  return {
    method: 'POST',
    headers: { authorization: `Basic ${credentials}` },
    body: new URLSearchParams({ grant_type: 'client_credentials', ...params }),
  }
}

export function sqlString(value) {
  return `'${String(value).replaceAll("'", "''")}'`
}
