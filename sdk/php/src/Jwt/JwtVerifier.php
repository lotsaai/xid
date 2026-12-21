<?php

declare(strict_types=1);

namespace Xid\Jwt;

use Xid\Exception\TokenException;

/** Verify only XID ML-DSA-65 access tokens against the configured JWKS. */
final class JwtVerifier
{
    // PHP's OpenSSL extension uses algorithm ID zero for a signature with no external digest.
    private const NO_EXTERNAL_DIGEST = 0;
    private float $nextRefresh = 0.0;

    public function __construct(
        private readonly JwksCache $jwksCache,
        private readonly string $issuer,
        private readonly ?string $audience = null,
        private readonly int $clockLeeway = 0,
        private readonly ?string $tenantId = null,
    ) {}

    public function verify(string $token): Claims
    {
        if ($this->audience === null || trim($this->audience) === '') {
            throw new TokenException('A resource audience is required');
        }
        $parts = explode('.', $token, 4);
        if (count($parts) !== 3) {
            throw new TokenException('Malformed compact JWT');
        }
        try {
            $header = self::object(PqJose::decode($parts[0]));
        } catch (\InvalidArgumentException | \JsonException $e) {
            throw new TokenException('Malformed JWT header', $e);
        }
        if (($header['alg'] ?? null) !== PqJose::ALGORITHM) {
            throw new TokenException('Unsupported algorithm; expected ML-DSA-65');
        }
        $kid = $header['kid'] ?? null;
        if (!self::nonblank($kid)) {
            throw new TokenException('Missing JWT kid');
        }
        if (count($header) !== 3 || !in_array($header['typ'] ?? null, ['at+jwt', 'application/at+jwt'], true)) {
            throw new TokenException('Invalid access token header');
        }
        try {
            $raw = PqJose::decode($parts[1]);
            $signature = PqJose::decode($parts[2]);
        } catch (\InvalidArgumentException $e) {
            throw new TokenException('Malformed JWT payload or signature', $e);
        }
        if (strlen($signature) !== 3309) {
            throw new TokenException('Invalid ML-DSA-65 signature size');
        }
        $pem = $this->selectKey($kid);
        $key = @openssl_pkey_get_public($pem);
        if ($key === false) {
            throw new TokenException('Unable to import ML-DSA-65 key; check OpenSSL provider support');
        }
        $verified = @openssl_verify($parts[0] . '.' . $parts[1], $signature, $key, self::NO_EXTERNAL_DIGEST);
        if ($verified !== 1) {
            throw new TokenException('ML-DSA-65 signature verification failed');
        }
        try {
            $payload = self::object($raw);
        } catch (\JsonException $e) {
            throw new TokenException('Malformed JWT payload', $e);
        }
        $this->validateClaims($payload);
        return new Claims($payload);
    }

    private function selectKey(string $kid): string
    {
        $key = $this->matchingKey($kid, $this->jwksCache->getRawJwks());
        if ($key === null && ($now = hrtime(true) / 1e9) >= $this->nextRefresh) {
            $this->nextRefresh = $now + 5;
            $this->jwksCache->refresh();
            $key = $this->matchingKey($kid, $this->jwksCache->getRawJwks());
        }
        return $key ?? throw new TokenException('No matching JWKS key found');
    }

    private function matchingKey(string $kid, array $jwks): ?string
    {
        $selected = null;
        foreach ($jwks['keys'] as $entry) {
            if (!is_array($entry) || ($entry['kid'] ?? null) !== $kid) {
                continue;
            }
            if ($selected !== null) {
                throw new TokenException('Duplicate JWKS key identifier');
            }
            $selected = $entry;
        }
        return $selected === null ? null : PqJose::publicPem($selected);
    }

    private static function object(string $json): array
    {
        $decoded = json_decode($json, false, 64, JSON_THROW_ON_ERROR);
        if (!$decoded instanceof \stdClass) {
            throw new \JsonException('Expected JSON object');
        }
        return (array) $decoded;
    }

    private static function nonblank(mixed $value): bool
    {
        return is_string($value) && trim($value) !== '';
    }

    private function validateClaims(array $payload): void
    {
        if (!self::nonblank($payload['iss'] ?? null) || $payload['iss'] !== $this->issuer) {
            throw new TokenException('Invalid token issuer');
        }
        $aud = $payload['aud'] ?? null;
        $audiences = is_string($aud) ? [$aud] : $aud;
        if (!is_array($audiences) || !array_is_list($audiences) || !in_array($this->audience, $audiences, true)) {
            throw new TokenException('Invalid token audience');
        }
        foreach ($audiences as $value) {
            if (!self::nonblank($value)) {
                throw new TokenException('Invalid token audience');
            }
        }
        if (!self::nonblank($payload['sub'] ?? null)) {
            throw new TokenException('Missing or invalid token subject (sub)');
        }
        if (!self::nonblank($payload['tenant_id'] ?? null)
            || ($this->tenantId !== null && $payload['tenant_id'] !== $this->tenantId)) {
            throw new TokenException('Invalid token tenant');
        }
        if (array_key_exists('cnf', $payload)) {
            throw new TokenException('Sender-constrained tokens require proof of possession');
        }
        foreach (['exp', 'iat', 'nbf'] as $field) {
            if (!is_int($payload[$field] ?? null) || abs($payload[$field]) > 9007199254740991) {
                throw new TokenException("Missing or invalid $field claim");
            }
        }
        $start = max($payload['iat'], $payload['nbf']);
        if ($payload['exp'] <= $start) {
            throw new TokenException('Invalid token lifetime');
        }
        $now = time();
        if ($payload['exp'] <= $now - $this->clockLeeway) {
            throw new TokenException('Token has expired');
        }
        if ($start > $now + $this->clockLeeway) {
            throw new TokenException('Token not yet valid');
        }
    }
}
