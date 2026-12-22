# frozen_string_literal: true

require "minitest/autorun"
require "openssl"
require "base64"
require "json"

# Load the SDK from lib/ (passed via -Ilib)
require "xid"

# Load remaining test files from ARGV when the glob pattern passes multiple
# *_test.rb files to a single ruby invocation (e.g. ruby -Ilib -Itest test/*_test.rb).
# Guard ensures each file is only loaded once.
if !defined?(XID_TEST_SUITE_LOADED)
  XID_TEST_SUITE_LOADED = true # rubocop:disable Style/MutableConstant
  # ARGV contains the remaining files not yet loaded as the script
  ARGV.select { |f| f.end_with?("_test.rb") }.each do |path|
    full = File.expand_path(path)
    require full unless $LOADED_FEATURES.include?(full)
  end
end

module TestHelpers
  def self.build_pq_jwt(key, payload:, header_overrides: {})
    header = { "alg" => "ML-DSA-65", "typ" => "at+jwt", "kid" => "test-kid" }.merge(header_overrides)
    input = "#{b64url_encode(JSON.generate(header))}.#{b64url_encode(JSON.generate(payload))}"
    "#{input}.#{b64url_encode(key.sign(nil, input))}"
  end

  # Build a JWT signed with an OpenSSL::PKey::RSA key using RS256.
  def self.build_jwt_rs256(key, payload:, header_overrides: {})
    header = { "alg" => "RS256", "typ" => "JWT", "kid" => "rsa-kid" }.merge(header_overrides)
    h = b64url_encode(JSON.generate(header))
    p = b64url_encode(JSON.generate(payload))
    signing_input = "#{h}.#{p}"

    raw_sig = key.sign(OpenSSL::Digest::SHA256.new, signing_input)
    "#{signing_input}.#{b64url_encode(raw_sig)}"
  end

  # Build a JWT with the given alg header but a garbage/absent signature.
  # Used to test algorithm rejection before signature verification.
  def self.build_jwt_with_alg(payload, alg:)
    header = { "alg" => alg, "typ" => "JWT" }
    h = b64url_encode(JSON.generate(header))
    p = b64url_encode(JSON.generate(payload))
    # Provide a dummy (non-empty) third segment so split(".") gives 3 parts
    "#{h}.#{p}.#{b64url_encode("fakesig")}"
  end

  def self.b64url_encode(s)
    Base64.strict_encode64(s).tr("+/", "-_").gsub("=", "")
  end

  # Build a mock JWKS cache backed by an in-memory key map.
  # Accepts kid -> OpenSSL::PKey
  def self.mock_jwks_cache(key_map)
    MockJwksCache.new(key_map)
  end

  class MockJwksCache
    def initialize(key_map)
      # Normalize: each value must be an Array of public keys
      @key_map = key_map.transform_keys(&:to_s).transform_values do |v|
        Array(v)
      end
    end

    def keys(kid: nil)
      return @key_map.values.flatten if kid.nil?

      @key_map[kid.to_s] || []
    end

    def invalidate!
      # no-op for tests
    end
  end
end
