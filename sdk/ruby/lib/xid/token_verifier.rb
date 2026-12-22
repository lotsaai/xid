# frozen_string_literal: true

require_relative "pq_jose"

module Xid
  # Verify XID access tokens using ML-DSA-65 and a trusted JWKS.
  class TokenVerifier
    def initialize(jwks_cache:, issuer:, audience: nil, leeway: 60, tenant_id: nil)
      @jwks_cache = jwks_cache
      @issuer = issuer
      @audience = Array(audience)
      @leeway = leeway
      @tenant_id = tenant_id
    end

    def verify!(token)
      unless !@audience.empty? && @audience.all? { |aud| nonblank?(aud) }
        raise TokenVerificationError, "A resource audience is required"
      end

      parts = token.to_s.split(".", -1)
      raise TokenVerificationError, "Malformed JWT: expected 3 segments" unless parts.length == 3

      header = PqJose.object(PqJose.decode(parts[0]))
      raise TokenVerificationError, "Unsupported algorithm; expected ML-DSA-65" unless header["alg"] == PqJose::ALGORITHM
      kid = header["kid"]
      unless header.size == 3 && nonblank?(kid) && %w[at+jwt application/at+jwt].include?(header["typ"])
        raise TokenVerificationError, "Invalid access token header"
      end

      raw_payload = PqJose.decode(parts[1])
      signature = PqJose.decode(parts[2])
      raise TokenVerificationError, "Invalid ML-DSA-65 signature size" unless signature.bytesize == 3309

      keys = @jwks_cache.keys(kid: kid)
      raise TokenVerificationError, "No matching JWKS key found" unless keys.size == 1
      unless keys.first.verify(nil, signature, "#{parts[0]}.#{parts[1]}")
        raise TokenVerificationError, "JWT signature verification failed"
      end

      payload = PqJose.object(raw_payload)
      validate_claims!(payload)
      Claims.new(payload)
    rescue ArgumentError, JSON::ParserError
      raise TokenVerificationError, "Malformed JWT encoding"
    rescue OpenSSL::PKey::PKeyError
      raise TokenVerificationError, "ML-DSA-65 key or signature verification failed"
    end

    private

    def nonblank?(value)
      value.is_a?(String) && !value.strip.empty?
    end

    def validate_claims!(payload)
      unless nonblank?(payload["iss"]) && payload["iss"] == @issuer
        raise TokenVerificationError, "Invalid token issuer"
      end
      audiences = Array(payload["aud"])
      unless audiences.all? { |aud| nonblank?(aud) } && (@audience & audiences).any?
        raise TokenVerificationError, "Invalid token audience"
      end
      unless nonblank?(payload["sub"]) && nonblank?(payload["tenant_id"]) &&
          (@tenant_id.nil? || payload["tenant_id"] == @tenant_id)
        raise TokenVerificationError, "Invalid subject or tenant"
      end
      raise TokenVerificationError, "Sender-constrained tokens require proof of possession" if payload.key?("cnf")

      exp, iat, nbf = payload.values_at("exp", "iat", "nbf")
      unless [exp, iat, nbf].all? { |t| t.is_a?(Numeric) && t.finite? && t.abs <= (2**53 - 1) } && exp > [iat, nbf].max
        raise TokenVerificationError, "Invalid token lifetime"
      end
      now = Time.now.to_f
      raise TokenVerificationError, "Token has expired" if exp <= now - @leeway
      raise TokenVerificationError, "Token not yet valid" if [iat, nbf].max > now + @leeway
    end
  end
end
