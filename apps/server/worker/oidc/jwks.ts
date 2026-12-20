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
  // 含 activeKid:轮换 publish_next 改变密钥集时 key 变化,旧缓存自然失效。
  // Includes a SHA-256 (Web Crypto) of the sorted PQ kid set: publishing or retiring an ML-DSA-65
  // public key changes the key at once, so a cache entry missing a new kid is never served before
  // activation. The digest is fixed-length, so retiring kids accumulated over rotations never grow
  // the KV key without bound. Every invalidation must derive its key through this function.
  const base = `jwks:${issuer}:${activeKid}`
  if (pqKids.length === 0) return base
  return `${base}:pq:${await sha256Hex([...pqKids].sort().join(','))}`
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
