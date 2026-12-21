// /jwks 端点(03 章 1、signing-keys rule):多 kid 并行输出所有未过期公钥,轮换不中断验证。
// 公钥集来自 TenantContext active 密钥材料,经 @xid-kit/crypto buildJwks 组装;KV 缓存 TTL 1h。

import { buildJwks, mlDsaPublicJwk, sha256Hex } from '@xid-kit/crypto'
import type { Jwks, MlDsaPublicJwk } from '@xid-kit/crypto'
import type { Context, Hono } from 'hono'
import type { XidHonoEnv } from '../lib/types'
import { JWKS_CACHE_TTL_SEC } from '../lib/ttl'

export async function jwksCacheKey(
  issuer: string,
  activeKid: string,
  pqKids: readonly string[] = [],
): Promise<string> {
  // Versioned, fixed-length and unambiguous: JSON keeps a ':' or ',' inside the issuer or a kid from
  // colliding with another tuple, and the digest bounds the KV key for any issuer, kid or rotation
  // count. Publishing or retiring a PQ key changes the key, so a JWKS cached before it is never
  // served. /jwks reads and every invalidation must derive the key through this function.
  const tuple = JSON.stringify([issuer, activeKid, [...pqKids].sort()])
  return `jwks:v2:${await sha256Hex(tuple)}`
}

// Classical kids come first in their original order; optional ML-DSA-65 public keys are appended in
// RFC 9964 AKP shape and published before activation.
export type PublishedJwks = { keys: (Jwks['keys'][number] | MlDsaPublicJwk)[] }

async function getJwks(c: Context<XidHonoEnv>): Promise<PublishedJwks> {
  const ctx = c.get('tenant')
  const pqKeys = ctx.pqSigningKeys ?? []
  const key = await jwksCacheKey(
    ctx.issuer,
    ctx.signingKeys.activeKid,
    pqKeys.map((k) => k.kid),
  )
  const cached = await c.env.CACHE.get(key, 'json')
  if (cached) return cached as PublishedJwks
  const jwks: PublishedJwks = {
    keys: [...buildJwks(ctx.signingKeys.keys).keys, ...pqKeys.map(mlDsaPublicJwk)],
  }
  await c.env.CACHE.put(key, JSON.stringify(jwks), { expirationTtl: JWKS_CACHE_TTL_SEC })
  return jwks
}

// 注册 /jwks 路由(wire 阶段统一挂载)。
export function registerJwksRoutes(app: Hono<XidHonoEnv>): void {
  app.get('/jwks', async (c) => {
    const jwks = await getJwks(c)
    return c.json(jwks, 200, {
      'content-type': 'application/jwk-set+json',
      'cache-control': `public, max-age=${JWKS_CACHE_TTL_SEC}`,
      'access-control-allow-origin': '*',
    })
  })
}
