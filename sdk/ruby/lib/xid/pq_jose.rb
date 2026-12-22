# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

module Xid
  # Wire encoding only; OpenSSL provides the ML-DSA-65 implementation.
  module PqJose
    ALGORITHM = "ML-DSA-65"
    OID = "2.16.840.1.101.3.4.3.18"

    class UniqueObject < Hash
      def []=(key, value)
        raise JSON::ParserError, "Duplicate JSON member" if key?(key)

        super
      end
    end

    def self.object(bytes)
      value = JSON.parse(bytes.force_encoding(Encoding::UTF_8), object_class: UniqueObject)
      raise JSON::ParserError, "Expected JSON object" unless value.is_a?(Hash)

      value
    end

    def self.decode(segment)
      unless segment.is_a?(String) && /\A[A-Za-z0-9_-]+\z/.match?(segment)
        raise ArgumentError, "Invalid base64url segment"
      end

      bytes = Base64.urlsafe_decode64(segment)
      raise ArgumentError, "Noncanonical base64url segment" unless Base64.urlsafe_encode64(bytes, padding: false) == segment

      bytes
    end

    def self.public_key(jwk)
      return unless jwk["kty"] == "AKP" && jwk["alg"] == ALGORITHM
      return if jwk.key?("priv") || jwk.key?("d")
      return if jwk.key?("use") && jwk["use"] != "sig"
      return if jwk.key?("key_ops") && jwk["key_ops"] != ["verify"]

      bytes = decode(jwk["pub"])
      return unless bytes.bytesize == 1952

      algorithm = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(OID)])
      der = OpenSSL::ASN1::Sequence([algorithm, OpenSSL::ASN1::BitString(bytes)]).to_der
      OpenSSL::PKey.read(der)
    rescue ArgumentError
      nil
    end
  end
end
