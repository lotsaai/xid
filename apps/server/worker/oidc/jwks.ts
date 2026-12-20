// /jwks 端点(03 章 1、signing-keys rule):多 kid 并行输出所有未过期公钥,轮换不中断验证。
// 公钥集来自 TenantContext active 密钥材料,经 @xid-kit/crypto buildJwks 组装;KV 缓存 TTL 1h。

import { buildJwks, mlDsaPublicJwk } from '@xid-kit/crypto'
import type { Jwks, MlDsaPublicJwk } from '@xid-kit/crypto'
import type { Context, Hono } from 'hono'
import type { XidHonoEnv } from '../lib/types'
import { JWKS_CACHE_TTL_SEC } from '../lib/ttl'

export function jwksCacheKey(
  issuer: string,
  activeKid: string,
  pqKids: readonly string[] = [],
): string {
  // 含 activeKid:轮换 publish_next 改变密钥集时 key 变化,旧缓存自然失效。
  // 含排序后的 PQ kid 集合:发布或退役 ML-DSA-65 公钥立即换键,激活前绝不返回缺新 kid 的缓存。
  const base = `jwks:${issuer}:${activeKid}`
  return pqKids.length === 0 ? base : `${base}:pq:${[...pqKids].sort().join(',')}`
}

// 经典 kid 在前保持原顺序;可选 ML-DSA-65 公钥以 RFC 9964 AKP 形状追加,先于激活发布。
export type PublishedJwks = { keys: (Jwks['keys'][number] | MlDsaPublicJwk)[] }

async function getJwks(c: Context<XidHonoEnv>): Promise<PublishedJwks> {
  const ctx = c.get('tenant')
  const pqKeys = ctx.pqSigningKeys ?? []
  const key = jwksCacheKey(
    ctx.issuer,
    ctx.signingKeys.activeKid,
    pqKeys.map((k) => k.kid),
  )
  const cached = await c.env.CACHE.get(key, 'json')
  if (cached) return cached as PublishedJwks
  const jwks: PublishedJwks = {
    keys: [
      ...buildJwks(ctx.signingKeys.keys).keys,
      ...pqKeys.map(mlDsaPublicJwk),
    ],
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
