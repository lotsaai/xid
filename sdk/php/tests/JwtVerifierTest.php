<?php

declare(strict_types=1);

namespace Xid\Tests;

use PHPUnit\Framework\TestCase;
use Xid\Exception\TokenException;
use Xid\Jwt\Claims;
use Xid\Jwt\JwtVerifier;
use Xid\Tests\Support\TestHelpers;

/**
 * JwtVerifier 单元测试。
 */
final class JwtVerifierTest extends TestCase
{
    private \OpenSSLAsymmetricKey $pqKey;
    /** @var array<string, mixed> */
    private array $pqJwks;

    protected function setUp(): void
    {
        $this->pqKey = TestHelpers::pqKey();
        $this->pqJwks = TestHelpers::pqKeyToJwksArray($this->pqKey, 'test-kid');
    }

    public function test_verify_valid_mldsa65_token(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token  = TestHelpers::buildPqJwt($this->pqKey, TestHelpers::validPayload());
        $claims = $verifier->verify($token);

        $this->assertInstanceOf(Claims::class, $claims);
        $this->assertSame('usr_123', $claims->sub());
        $this->assertSame('https://xid.dev', $claims->iss());
        $this->assertContains('my_client_id', $claims->aud());
    }

    public function test_reject_genuine_rs256_token(): void
    {
        $rsaKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        $rsaJwks   = TestHelpers::rsaKeyToJwksArray($rsaKey, 'rsa-kid');
        $cache     = TestHelpers::makeMockJwksCache($rsaJwks);
        $verifier  = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token  = TestHelpers::buildRs256Jwt($rsaKey, TestHelpers::validPayload());
        $this->expectException(TokenException::class);
        $this->expectExceptionMessage('Unsupported algorithm');
        $verifier->verify($token);
    }

    public function test_verify_expired_token_throws(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 0);

        $token = TestHelpers::buildPqJwt(
            $this->pqKey,
            TestHelpers::validPayload(['exp' => time() - 1, 'iat' => time() - 3600, 'nbf' => time() - 3600])
        );

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/expired/i');
        $verifier->verify($token);
    }

    public function test_shared_vectors_enforce_pq_access_profile_and_tenant(): void
    {
        $data = json_decode(file_get_contents(__DIR__ . '/../../testdata/pq/vectors.json'), true, 64, JSON_THROW_ON_ERROR);
        $cache = TestHelpers::makeMockJwksCache($data['jwks']);
        $verifier = new JwtVerifier($cache, $data['issuer'], $data['audience'], tenantId: $data['tenant']);
        $this->assertSame('user-vector', $verifier->verify($data['tokens']['ML-DSA-65-access'])->sub());
        foreach (['ES256-access', 'ES384-access', 'ML-DSA-65-id'] as $name) {
            try {
                $verifier->verify($data['tokens'][$name]);
                self::fail("Accepted $name");
            } catch (TokenException $e) {
                self::assertMatchesRegularExpression('/Unsupported algorithm|Invalid access token header/', $e->getMessage());
            }
        }
        $wrongTenant = new JwtVerifier($cache, $data['issuer'], $data['audience'], tenantId: 'wrong-tenant');
        $this->expectExceptionMessage('Invalid token tenant');
        $wrongTenant->verify($data['tokens']['ML-DSA-65-access']);
    }

    public function test_verify_wrong_issuer_throws(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token = TestHelpers::buildPqJwt(
            $this->pqKey,
            TestHelpers::validPayload(['iss' => 'https://evil.example.com'])
        );

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/issuer/i');
        $verifier->verify($token);
    }

    public function test_verify_wrong_audience_throws(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token = TestHelpers::buildPqJwt(
            $this->pqKey,
            TestHelpers::validPayload(['aud' => 'wrong_client'])
        );

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/audience/i');
        $verifier->verify($token);
    }

    public function test_verify_nbf_not_yet_valid_throws(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 0);

        $token = TestHelpers::buildPqJwt(
            $this->pqKey,
            TestHelpers::validPayload(['nbf' => time() + 60])
        );

        $this->expectException(TokenException::class);
        $verifier->verify($token);
    }

    public function test_reject_algorithm_none(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token = TestHelpers::buildJwtBadAlg(TestHelpers::validPayload(), 'none');

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/Unsupported algorithm/i');
        $verifier->verify($token);
    }

    public function test_reject_algorithm_hs256(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token = TestHelpers::buildJwtBadAlg(TestHelpers::validPayload(), 'HS256');

        $this->expectException(TokenException::class);
        $this->expectExceptionMessage('Unsupported algorithm; expected ML-DSA-65');
        $verifier->verify($token);
    }

    public function test_unknown_kid_triggers_jwks_refresh(): void
    {
        $cache    = TestHelpers::makeRefreshingJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token  = TestHelpers::buildPqJwt($this->pqKey, TestHelpers::validPayload());
        $claims = $verifier->verify($token);

        $this->assertSame('usr_123', $claims->sub());
    }

    public function test_guest_amr_marks_claims_as_guest(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token  = TestHelpers::buildPqJwt(
            $this->pqKey,
            TestHelpers::validPayload(['amr' => ['guest']])
        );
        $claims = $verifier->verify($token);

        $this->assertTrue($claims->isGuest());
    }

    public function test_non_guest_amr_is_not_guest(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token  = TestHelpers::buildPqJwt(
            $this->pqKey,
            TestHelpers::validPayload(['amr' => ['pwd']])
        );
        $claims = $verifier->verify($token);

        $this->assertFalse($claims->isGuest());
    }

    public function test_missing_amr_is_not_guest(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $token  = TestHelpers::buildPqJwt($this->pqKey, TestHelpers::validPayload());
        $claims = $verifier->verify($token);

        $this->assertFalse($claims->isGuest());
    }

    public function test_missing_sub_throws(): void
    {
        $cache    = TestHelpers::makeMockJwksCache($this->pqJwks);
        $verifier = new JwtVerifier($cache, 'https://xid.dev', 'my_client_id', 60);

        $payload = TestHelpers::validPayload();
        unset($payload['sub']);

        $token = TestHelpers::buildPqJwt($this->pqKey, $payload);

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/sub/i');
        $verifier->verify($token);
    }
}