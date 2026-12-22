# frozen_string_literal: true

require_relative "test_helper"
require "minitest/mock"

class RequestAuthenticatorTest < Minitest::Test
  ISSUER   = "https://xid.dev"
  AUDIENCE = "test_client"
  KID      = "auth-kid"

  def setup
    @pq_key = OpenSSL::PKey.generate_key("ML-DSA-65")
    cache     = TestHelpers.mock_jwks_cache(KID => OpenSSL::PKey.read(@pq_key.public_to_der))
    @verifier = Xid::TokenVerifier.new(
      jwks_cache: cache,
      issuer: ISSUER,
      audience: AUDIENCE
    )
    @auth = Xid::RequestAuthenticator.new(token_verifier: @verifier)
  end

  def valid_token
    now = Time.now.to_i
    payload = {
      "sub" => "usr_abc",
      "iss" => ISSUER,
      "aud" => AUDIENCE,
      "exp" => now + 3600,
      "iat" => now,
      "nbf" => now,
      "tenant_id" => "test-tenant"
    }
    TestHelpers.build_pq_jwt(@pq_key, payload: payload, header_overrides: { "kid" => KID })
  end

  # --- Bearer token in Authorization header -----------------------------------

  def test_signed_in_via_bearer_header
    env   = { "HTTP_AUTHORIZATION" => "Bearer #{valid_token}" }
    state = @auth.authenticate_env(env)

    assert state.signed_in?
    assert_equal "usr_abc", state.claims.sub
  end

  def test_bearer_case_insensitive_prefix
    env   = { "HTTP_AUTHORIZATION" => "BEARER #{valid_token}" }
    state = @auth.authenticate_env(env)

    assert state.signed_in?
  end

  def test_bearer_accepts_multiple_spaces
    env   = { "HTTP_AUTHORIZATION" => "Bearer    #{valid_token}   " }
    state = @auth.authenticate_env(env)

    assert state.signed_in?
  end

  def test_bearer_rejects_missing_token
    state = @auth.authenticate_env({ "HTTP_AUTHORIZATION" => "Bearer    " })

    refute state.signed_in?
  end

  def test_bearer_rejects_tab_separator
    state = @auth.authenticate_env({ "HTTP_AUTHORIZATION" => "Bearer\t#{valid_token}" })

    refute state.signed_in?
  end

  # --- Cookie fallback --------------------------------------------------------

  def test_signed_in_via_cookie
    auth = Xid::RequestAuthenticator.new(
      token_verifier: @verifier,
      cookie_name: "__xid_token"
    )
    env   = { "HTTP_COOKIE" => "__xid_token=#{valid_token}" }
    state = auth.authenticate_env(env)

    assert state.signed_in?
    assert_equal "usr_abc", state.claims.sub
  end

  def test_bearer_takes_precedence_over_cookie
    auth = Xid::RequestAuthenticator.new(
      token_verifier: @verifier,
      cookie_name: "__xid_token"
    )
    bad_token = "obviously.bad.token"
    env = {
      "HTTP_AUTHORIZATION" => "Bearer #{valid_token}",
      "HTTP_COOKIE"        => "__xid_token=#{bad_token}"
    }
    state = auth.authenticate_env(env)
    assert state.signed_in?
  end

  def test_implicit_and_core_cookies_are_ignored
    env = {
      "HTTP_COOKIE" =>
        "__xid_token=#{valid_token}; __session=#{valid_token}; " \
        "__Host-xid.rt.abcdefgh=#{valid_token}"
    }
    state = @auth.authenticate_env(env)
    refute state.signed_in?
    assert_match(/No token found/, state.reason)
  end

  # --- No token ---------------------------------------------------------------

  def test_unauthenticated_when_no_token
    state = @auth.authenticate_env({})

    refute state.signed_in?
    assert_match(/No token found/, state.reason)
  end

  # --- Bad token --------------------------------------------------------------

  def test_unauthenticated_when_token_is_expired
    now  = Time.now.to_i
    payload = { "sub" => "usr_x", "iss" => ISSUER, "aud" => AUDIENCE,
                "exp" => now - 7200, "iat" => now - 7500, "nbf" => now - 7500, "tenant_id" => "test-tenant" }
    expired_token = TestHelpers.build_pq_jwt(@pq_key, payload: payload, header_overrides: { "kid" => KID })
    env = { "HTTP_AUTHORIZATION" => "Bearer #{expired_token}" }

    state = @auth.authenticate_env(env)
    refute state.signed_in?
    refute_nil state.reason
  end

  def test_unauthenticated_when_token_is_garbage
    env   = { "HTTP_AUTHORIZATION" => "Bearer totally.not.a.jwt.at.all" }
    state = @auth.authenticate_env(env)

    refute state.signed_in?
    refute_nil state.reason
  end

  # --- JWKS unavailable -------------------------------------------------------

  Request = Struct.new(:headers) do
    def get_header(name) = headers[name]
  end

  # Refuses every JWKS connection in-process, so the real JwksCache fetch handling runs
  # without network traffic.
  def with_unreachable_client
    refused = Net::HTTP.new("xid.dev", 443)
    attempts = 0
    refused.define_singleton_method(:request) do |*|
      attempts += 1
      raise Errno::ECONNREFUSED
    end
    config = Xid::Configuration.new
    config.issuer = ISSUER
    config.audience = AUDIENCE
    config.jwks_uri = "https://xid.dev/jwks"
    Net::HTTP.stub(:new, refused) { yield Xid::Client.new(config) }
    assert_equal 1, attempts
  end

  def kid_token
    TestHelpers.build_pq_jwt(@pq_key, payload: { "sub" => "usr_abc" }, header_overrides: { "kid" => KID })
  end

  def assert_jwks_unavailable(state, token)
    refute state.signed_in?
    assert_equal "JWKS unavailable", state.reason
    refute_includes state.reason, token
  end

  def test_client_returns_jwks_unavailable_for_env_when_jwks_unreachable
    token = kid_token
    with_unreachable_client do |client|
      assert_jwks_unavailable(client.authenticate_request({ "HTTP_AUTHORIZATION" => "Bearer #{token}" }), token)
    end
  end

  def test_client_returns_jwks_unavailable_for_request_when_jwks_unreachable
    token = kid_token
    with_unreachable_client do |client|
      state = client.authenticate_request(Request.new({ "HTTP_AUTHORIZATION" => "Bearer #{token}" }))
      assert_jwks_unavailable(state, token)
    end
  end

  def test_direct_verify_still_raises_jwks_error_when_jwks_unreachable
    with_unreachable_client do |client|
      error = assert_raises(Xid::JwksError) { client.verify_token(kid_token) }
      assert_equal "JWKS network error", error.message
    end
  end

  def test_missing_ml_dsa_provider_is_jwks_unavailable_and_raises_on_direct_verify
    jwks = JSON.generate({ "keys" => [{ "kty" => "AKP", "alg" => "ML-DSA-65", "kid" => KID,
                                        "pub" => TestHelpers.b64url_encode("\0" * 1952) }] })
    cache = Xid::JwksCache.new(jwks_uri: "https://xid.dev/jwks")
    cache.define_singleton_method(:fetch_document) { jwks.dup }
    verifier = Xid::TokenVerifier.new(jwks_cache: cache, issuer: ISSUER, audience: AUDIENCE)
    auth = Xid::RequestAuthenticator.new(token_verifier: verifier)
    token = kid_token
    no_provider = ->(_jwk) { raise OpenSSL::PKey::PKeyError, "unsupported algorithm" }

    Xid::PqJose.stub(:public_key, no_provider) do
      assert_jwks_unavailable(auth.authenticate_env({ "HTTP_AUTHORIZATION" => "Bearer #{token}" }), token)
      assert_jwks_unavailable(auth.authenticate(Request.new({ "HTTP_AUTHORIZATION" => "Bearer #{token}" })), token)
      error = assert_raises(Xid::JwksError) { verifier.verify!(token) }
      assert_match(/OpenSSL provider support/, error.message)
    end
  end

  def test_jwks_error_text_is_not_exposed_as_reason
    leaky = Object.new
    leaky.define_singleton_method(:keys) { |kid: nil| raise Xid::JwksError, "JWKS fetch failed: HTTP <script>#{kid}" }
    auth = Xid::RequestAuthenticator.new(
      token_verifier: Xid::TokenVerifier.new(jwks_cache: leaky, issuer: ISSUER, audience: AUDIENCE)
    )
    token = kid_token

    assert_jwks_unavailable(auth.authenticate_env({ "HTTP_AUTHORIZATION" => "Bearer #{token}" }), token)
  end

  def test_unknown_kid_remains_token_failure_not_jwks_unavailable
    token = TestHelpers.build_pq_jwt(@pq_key, payload: { "sub" => "usr_abc" }, header_overrides: { "kid" => "other" })
    state = @auth.authenticate_env({ "HTTP_AUTHORIZATION" => "Bearer #{token}" })

    refute state.signed_in?
    assert_equal "No matching JWKS key found", state.reason
  end
end
