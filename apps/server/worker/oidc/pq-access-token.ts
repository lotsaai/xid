// 可选 ML-DSA-65 client_credentials access token(RFC 9068 at+jwt,RFC 9964 AKP 公钥)。
// 只有 resource server 要求 ML-DSA-65 时才进入本路径;租户与 client 都 opt-in 才签发,否则失败,
// 绝不静默降级为 ES256。运行时不支持、密钥缺失或未过 JWKS 预热窗口时 fail closed。

import { loadMlDsaSigningKey, signMlDsaJwt } from '@xid-kit/crypto'
import { buildAccessTokenClaims } from '@xid-kit/protocol'
import type { PqSigningKeyMaterial, Result, TenantContext, XidError } from '@xid-kit/types'
import { PQ_SIGNING_ALG } from '@xid-kit/types'
import { decodeKek } from './shared'
import type { ClientRow } from './shared'
import { accessOptions, accessTtl, fail } from './token-issue'
import type { ResourceServerRow, TokenContext } from './token-issue'

export type PqAccessTokenDecision = 'classical' | 'ml_dsa' | 'denied'

// 纯策略:resource server 决定是否需要 PQ;租户与 client 是许可,不是触发条件。
export function decidePqAccessToken(input: {
  tenantOptIn: boolean
  clientSigningAlg: string | null
  resourceSigningAlg: string | null
}): PqAccessTokenDecision {
  if (input.resourceSigningAlg !== PQ_SIGNING_ALG) return 'classical'
  if (!input.tenantOptIn || input.clientSigningAlg !== PQ_SIGNING_ALG) return 'denied'
  return 'ml_dsa'
}

export function pqDecisionFor(
  ctx: TenantContext,
  client: Pick<ClientRow, 'accessTokenSigningAlg'>,
  resource: Pick<ResourceServerRow, 'signingAlg'> | null,
): PqAccessTokenDecision {
  return decidePqAccessToken({
    tenantOptIn: ctx.policy.token?.mlDsaClientCredentials === true,
    clientSigningAlg: client.accessTokenSigningAlg ?? null,
    resourceSigningAlg: resource?.signingAlg ?? null,
  })
}

function activePqKey(ctx: TenantContext): PqSigningKeyMaterial | undefined {
  return ctx.pqSigningKeys?.find((key) => key.status === 'active')
}

function unavailable(): Result<never, XidError> {
  return fail('temporarily_unavailable', 'ML-DSA-65 access tokens are unavailable', 503)
}

export async function issueMlDsaClientCredentialsToken(
  tc: TokenContext,
  input: { scope: string; audience: string },
): Promise<Result<string, XidError>> {
  const ctx = tc.c.get('tenant')
  const material = activePqKey(ctx)
  if (!material) return unavailable()
  const kekRaw = decodeKek(tc.c.env.KEK)
  const loaded = await loadMlDsaSigningKey(material.encryptedPrivateKey, kekRaw).finally(() =>
    kekRaw.fill(0),
  )
  if (!loaded.ok) return unavailable()
  const claims = buildAccessTokenClaims({
    ctx,
    subject: { userId: tc.clientId },
    clientId: tc.clientId,
    scope: input.scope,
    audience: input.audience,
    now: tc.now,
    ttlSec: accessTtl(tc),
    options: accessOptions({ tc }),
  })
  const token = await signMlDsaJwt(
    { kid: material.kid, typ: 'at+jwt', payload: claims },
    loaded.value,
  )
  return { ok: true, value: token }
}
