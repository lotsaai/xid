import { DEFAULT_SET_TTL_SEC } from '@xid-kit/protocol'
import { TOKEN_POLICY_BOUNDS } from '@xid-kit/types'
import { describe, expect, it } from 'vitest'
import {
  AUTHORIZATION_RESPONSE_TTL_SEC,
  BACKCHANNEL_LOGOUT_TOKEN_TTL_SEC,
  EMAIL_VERIFY_TTL_MS,
  INVITATION_EMAIL_CLAIM_TTL_MS,
  JWKS_CACHE_TTL_SEC,
  MAGIC_LINK_TTL_MS,
  MAX_SIGNED_TOKEN_TTL_SEC,
  PASSWORD_RESET_TTL_MS,
  SIGNING_KEY_OVERLAP_MS,
  TOKEN_EXCHANGE_ID_TOKEN_TTL_SEC,
} from '../ttl'

describe('signing key overlap', () => {
  it('covers the longest lifetime of every JWT XID signs', () => {
    for (const ttlSec of [
      TOKEN_POLICY_BOUNDS.accessTokenTtlSec.max,
      TOKEN_POLICY_BOUNDS.sessionTokenTtlSec.max,
      PASSWORD_RESET_TTL_MS / 1000,
      EMAIL_VERIFY_TTL_MS / 1000,
      INVITATION_EMAIL_CLAIM_TTL_MS / 1000,
      MAGIC_LINK_TTL_MS / 1000,
      BACKCHANNEL_LOGOUT_TOKEN_TTL_SEC,
      TOKEN_EXCHANGE_ID_TOKEN_TTL_SEC,
      AUTHORIZATION_RESPONSE_TTL_SEC,
      DEFAULT_SET_TTL_SEC,
    ]) {
      expect(ttlSec).toBeLessThanOrEqual(MAX_SIGNED_TOKEN_TTL_SEC)
    }
    expect(MAX_SIGNED_TOKEN_TTL_SEC).toBe(86_400)
  })

  it('adds the 60 s clock tolerance, its last accepted second and one JWKS TTL', () => {
    expect(SIGNING_KEY_OVERLAP_MS).toBe((86_400 + 60 + 1 + JWKS_CACHE_TTL_SEC) * 1000)
  })
})
