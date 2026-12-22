# frozen_string_literal: true

require_relative "test_helper"

class PqVectorsTest < Minitest::Test
  class FixtureJwks < Xid::JwksCache
    attr_reader :requests

    def initialize(*documents)
      super(jwks_uri: "https://issuer.example/jwks")
      @documents = documents
      @requests = 0
    end

    private

    def fetch_document
      document = @documents.fetch(@requests)
      @requests += 1
      JSON.generate(document)
    end
  end

  def test_shared_vectors_and_warm_rotation
    data = JSON.parse(File.read(File.expand_path("../../testdata/pq/vectors.json", __dir__)))
    old_key = OpenSSL::PKey.generate_key("ML-DSA-65")
    raw_old = OpenSSL::ASN1.decode(old_key.public_to_der).value.last.value
    old_jwk = { "kid" => "old", "kty" => "AKP", "alg" => "ML-DSA-65",
                "pub" => TestHelpers.b64url_encode(raw_old) }
    cache = FixtureJwks.new({ "keys" => [old_jwk] }, data.fetch("jwks"))
    verifier = Xid::TokenVerifier.new(jwks_cache: cache, issuer: data.fetch("issuer"),
                                      audience: data.fetch("audience"), tenant_id: data.fetch("tenant"))
    tokens = data.fetch("tokens")
    %w[ES256-access ES384-access ML-DSA-65-id].each do |name|
      assert_raises(Xid::TokenVerificationError) { verifier.verify!(tokens.fetch(name)) }
    end
    assert_equal 0, cache.requests
    assert_equal 1, cache.keys(kid: "old").size
    assert_equal "user-vector", verifier.verify!(tokens.fetch("ML-DSA-65-access")).sub
    assert_empty cache.keys(kid: "unknown")
    assert_equal 2, cache.requests
  end
end
