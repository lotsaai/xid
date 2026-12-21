# frozen_string_literal: true

require "net/http"
require "uri"
require_relative "pq_jose"

module Xid
  # Cache public ML-DSA-65 keys from a trusted HTTPS endpoint.
  class JwksCache
    DEFAULT_TTL = 3600
    MISS_INTERVAL = 5
    MAX_BYTES = 1 << 20

    def initialize(jwks_uri:, ttl: DEFAULT_TTL, http_timeout: 10)
      @uri = URI.parse(jwks_uri)
      unless @uri.is_a?(URI::HTTPS) && @uri.host && !@uri.userinfo && !@uri.fragment
        raise JwksError, "JWKS requires a trusted HTTPS URL"
      end

      @ttl = ttl
      @http_timeout = http_timeout
      @mutex = Mutex.new
      @key_map = {}
      @cached_at = nil
      @last_miss = -Float::INFINITY
    end

    def keys(kid: nil)
      @mutex.synchronize do
        now = monotonic
        if !@cached_at || now - @cached_at >= @ttl
          fetch!
          @last_miss = now if kid && !@key_map.key?(kid)
        elsif kid && !@key_map.key?(kid) && now - @last_miss >= MISS_INTERVAL
          @last_miss = now
          fetch!
        end
        kid.nil? ? @key_map.values : [@key_map[kid]].compact
      end
    end

    def invalidate!
      @mutex.synchronize do
        @key_map = {}
        @cached_at = nil
        @last_miss = -Float::INFINITY
      end
    end

    private

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def fetch!
      doc = PqJose.object(fetch_document)
      entries = doc["keys"]
      raise JwksError, "JWKS response missing 'keys' array" unless entries.is_a?(Array)

      seen = {}
      keys = {}
      entries.each do |jwk|
        next unless jwk.is_a?(Hash)

        kid = jwk["kid"]
        next unless kid.is_a?(String) && !kid.strip.empty?
        raise JwksError, "Duplicate JWKS key identifier" if seen.key?(kid)

        seen[kid] = true
        key = PqJose.public_key(jwk)
        keys[kid] = key if key
      end
      @key_map = keys
      @cached_at = monotonic
    rescue JSON::ParserError
      raise JwksError, "Malformed JWKS JSON"
    rescue OpenSSL::PKey::PKeyError
      raise JwksError, "Unable to import ML-DSA-65 key; check OpenSSL provider support"
    end

    def fetch_document
      http = Net::HTTP.new(@uri.host, @uri.port)
      http.use_ssl = true
      http.read_timeout = @http_timeout
      http.open_timeout = @http_timeout
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      body = +"".b
      http.request(Net::HTTP::Get.new(@uri.request_uri, { "Accept" => "application/json" })) do |response|
        raise JwksError, "JWKS fetch failed: HTTP #{response.code}" unless response.is_a?(Net::HTTPSuccess)

        response.read_body do |chunk|
          raise JwksError, "JWKS response exceeds size limit" if body.bytesize + chunk.bytesize > MAX_BYTES

          body << chunk
        end
      end
      body
    rescue IOError, SystemCallError, Timeout::Error, SocketError, OpenSSL::SSL::SSLError
      raise JwksError, "JWKS network error"
    end
  end
end
