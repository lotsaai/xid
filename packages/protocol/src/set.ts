// RFC 8417 Security Event Tokens, signed only with the caller's ML-DSA-65 signer (the TenantContext's
// active PQ key). There is no classical path: a caller without a signer must fail closed.

import type { TenantContext } from '@xid-kit/types'
import { signMlDsaJwt } from '@xid-kit/crypto'

export type SetDelivery = {
  streamId: string
  endpoint: string
}

export type SetSigner = { kid: string; privateKey: CryptoKey }

export const DEFAULT_SET_TTL_SEC = 300

export type SetEventInput = {
  ctx: TenantContext
  signer: SetSigner
  eventType: string
  subject: Record<string, unknown>
  audience: string
  now?: number
  ttlSec?: number
}

export async function signSet(input: SetEventInput): Promise<string> {
  const now = input.now ?? Math.floor(Date.now() / 1000)
  const ttlSec = input.ttlSec ?? DEFAULT_SET_TTL_SEC
  return signMlDsaJwt(
    {
      kid: input.signer.kid,
      typ: 'secevent+jwt',
      payload: {
        iss: input.ctx.issuer,
        aud: input.audience,
        iat: now,
        exp: now + ttlSec,
        jti: crypto.randomUUID(),
        events: { [input.eventType]: input.subject },
      },
    },
    input.signer.privateKey,
  )
}

export const CAEP_SESSION_REVOKED =
  'https://schemas.openid.net/secevent/caep/event-type/session-revoked'
export const RISC_ACCOUNT_CREDENTIAL_CHANGE =
  'https://schemas.openid.net/secevent/risc/event-type/account-credential-change'
