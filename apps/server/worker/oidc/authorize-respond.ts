// /authorize 回跳渲染(03 章 10.6):response_mode = query / fragment / form_post, plus the four JARM
// 2.3 modes. state 原样回传;错误也走同一回跳通道(client_id/redirect_uri 校验通过后,见 10.7)。
// JARM responses are signed only with the active ML-DSA-65 key; there is no classical or unsigned
// fallback.

import { signMlDsaJwt } from '@xid-kit/crypto'
import type { TenantContext } from '@xid-kit/types'
import type { Context } from 'hono'
import { AUTHORIZATION_RESPONSE_TTL_SEC } from '../lib/ttl'
import type { XidHonoEnv } from '../lib/types'
import type { PqSigner } from './shared'

export const RESPONSE_MODES = [
  'query',
  'fragment',
  'form_post',
  'query.jwt',
  'fragment.jwt',
  'form_post.jwt',
  'jwt',
] as const

export type ResponseMode = (typeof RESPONSE_MODES)[number]

// RFC 8725 3.11 explicit type, so a response JWT is never accepted as an ID, access or link token.
export const AUTHORIZATION_RESPONSE_TYP = 'oauth-authz-resp+jwt'

export function resolveResponseMode(raw: string | undefined): ResponseMode {
  const mode = (RESPONSE_MODES as readonly string[]).includes(raw ?? '')
    ? (raw as ResponseMode)
    : null
  // Only response_type=code is supported: its default is query, and JARM 2.3.4 maps jwt to query.jwt.
  if (mode === null) return 'query'
  return mode === 'jwt' ? 'query.jwt' : mode
}

export function isJwtResponseMode(mode: ResponseMode): boolean {
  return mode.endsWith('.jwt') || mode === 'jwt'
}

export async function signAuthorizationResponseJwt(input: {
  ctx: TenantContext
  signer: PqSigner
  clientId: string
  params: Record<string, string>
  now: number
}): Promise<string> {
  return signMlDsaJwt(
    {
      kid: input.signer.kid,
      typ: AUTHORIZATION_RESPONSE_TYP,
      payload: {
        ...input.params,
        iss: input.ctx.issuer,
        aud: input.clientId,
        exp: input.now + AUTHORIZATION_RESPONSE_TTL_SEC,
        iat: input.now,
        jti: crypto.randomUUID(),
      },
    },
    input.signer.privateKey,
  )
}

// HTML 实体转义(form_post 自动提交表单,防注入)。
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function buildFormPost(redirectUri: string, params: Record<string, string>): string {
  const inputs = Object.entries(params)
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}"/>`)
    .join('')
  return `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body onload="document.forms[0].submit()"><form method="post" action="${escapeHtml(
    redirectUri,
  )}">${inputs}</form></body></html>`
}

// 按 response_mode 回跳(成功 code 或错误参数共用)。params 已含 state(若有);JARM modes carry only
// the signed response parameter.
export function respondToRp(
  c: Context<XidHonoEnv>,
  input: { redirectUri: string; mode: ResponseMode; params: Record<string, string> },
): Response {
  const mode = input.mode === 'jwt' ? 'query' : input.mode.replace(/\.jwt$/, '')
  if (mode === 'form_post') {
    return c.body(buildFormPost(input.redirectUri, input.params), 200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    })
  }
  const url = new URL(input.redirectUri)
  const search = new URLSearchParams(input.params).toString()
  if (mode === 'fragment') {
    url.hash = search
  } else {
    url.search = url.search ? `${url.search.slice(1)}&${search}` : search
  }
  return c.redirect(url.toString(), 302)
}
