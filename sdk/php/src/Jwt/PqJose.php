<?php

declare(strict_types=1);

namespace Xid\Jwt;

/** Compact JWS and public AKP encoding; signature operations belong to OpenSSL. */
final class PqJose
{
    public const ALGORITHM = 'ML-DSA-65';
    private const SPKI_PREFIX = '308207b2300b0609608648016503040312038207a100';

    public static function decode(string $value): string
    {
        if (preg_match('/\A[A-Za-z0-9_-]+\z/', $value) !== 1) {
            throw new \InvalidArgumentException('Invalid base64url encoding');
        }
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        if ($decoded === false || rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=') !== $value) {
            throw new \InvalidArgumentException('Noncanonical base64url encoding');
        }
        return $decoded;
    }

    public static function publicPem(array $jwk): ?string
    {
        if (($jwk['kty'] ?? null) !== 'AKP' || ($jwk['alg'] ?? null) !== self::ALGORITHM
            || array_key_exists('priv', $jwk) || array_key_exists('d', $jwk)
            || (array_key_exists('use', $jwk) && $jwk['use'] !== 'sig')
            || (array_key_exists('key_ops', $jwk) && $jwk['key_ops'] !== ['verify'])
            || !is_string($jwk['pub'] ?? null) || strlen($jwk['pub']) !== 2603) {
            return null;
        }
        try {
            $raw = self::decode($jwk['pub']);
        } catch (\InvalidArgumentException) {
            return null;
        }
        if (strlen($raw) !== 1952) {
            return null;
        }
        // RFC 9881 SubjectPublicKeyInfo: ML-DSA-65 OID, absent parameters, raw public key.
        $der = hex2bin(self::SPKI_PREFIX) . $raw;
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }
}
