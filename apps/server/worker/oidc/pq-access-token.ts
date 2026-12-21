// Optional ML-DSA-65 client_credentials access tokens (RFC 9068 at+jwt, RFC 9964 AKP public key).
// This path runs only when the resource server requires ML-DSA-65; it issues only if both tenant
// and client opt in, otherwise it fails, never silently downgrading to ES256. Fails closed when
// there is no active key or the runtime cannot load it. The JWKS warm-up window is enforced at
// activation, so the active key is always already published.

import { loadMlDsaSigningKey, signMlDsaJwt } from '@xid-kit/crypto'
import { buildAccessTokenClaims } from '@xid-kit/protocol'
import type { PqSigningKeyMaterial, Result, TenantContext, XidError } from '@xid-kit/types'
import { PQ_SIGNING_ALG } from '@xid-kit/types'
import { decodeKek } from './shared'
import type { ClientRow } from './shared'
import { accessOptions, accessTtl, fail } from './token-issue'
import type { ResourceServerRow, TokenContext } from './token-issue'

export type PqAccessTokenDecision = 'classical' | 'ml_dsa' | 'denied'

// Pure policy: the resource server decides whether PQ is required; tenant and client opt-ins permit
// it but never trigger it.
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
