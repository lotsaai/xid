<?php

declare(strict_types=1);

namespace Xid\Jwt;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\SimpleCache\CacheInterface;
use Xid\Exception\JwksException;

/** Public ML-DSA-65 key cache for a trusted HTTPS JWKS endpoint. */
class JwksCache
{
    private const MAX_BYTES = 1048576;
    private ?array $local = null;
    private float $expiresAt = 0.0;
    private readonly string $cacheKey;

    public function __construct(
        private readonly string $jwksUri,
        private readonly CacheInterface|null $cache = null,
        private readonly int $ttl = 3600,
        private readonly array $httpOptions = [],
        private readonly ClientInterface|null $httpClient = null,
        private readonly RequestFactoryInterface|null $requestFactory = null,
    ) {
        $parts = parse_url($jwksUri);
        if ($parts === false || ($parts['scheme'] ?? null) !== 'https' || empty($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new \InvalidArgumentException('JWKS requires a trusted HTTPS URL');
        }
        if ($httpClient !== null && $requestFactory === null) {
            throw new \InvalidArgumentException('A request factory is required with a PSR-18 client');
        }
        $this->cacheKey = 'xid.jwks.pq.' . hash('sha256', $jwksUri);
    }

    /** Return public ML-DSA-65 PEM keys by key ID. */
    public function getKeys(): array
    {
        $result = [];
        foreach ($this->getRawJwks()['keys'] as $entry) {
            if (is_array($entry) && is_string($entry['kid'] ?? null)) {
                $key = PqJose::publicPem($entry);
                if ($key !== null) {
                    $result[$entry['kid']] = $key;
                }
            }
        }
        return $result;
    }

    /** Bypass both local and shared caches during rotation. */
    public function refresh(): array
    {
        $this->local = null;
        $this->cache?->delete($this->cacheKey);
        return $this->getKeys();
    }

    /** Return the JWKS document from the configured source. */
    public function getRawJwks(): array
    {
        $now = hrtime(true) / 1e9;
        if ($this->local !== null && $now < $this->expiresAt) {
            return $this->local;
        }
        if ($this->cache !== null) {
            $cached = $this->cache->get($this->cacheKey);
            if (is_array($cached)) {
                // Preserve the shared cache's own TTL rather than extending it locally.
                return $this->validateDocument($cached);
            }
        }
        try {
            $raw = $this->httpClient !== null ? $this->fetchPsr18() : $this->fetchStream();
            $document = $this->validateDocument(json_decode($raw, true, 64, JSON_THROW_ON_ERROR));
        } catch (JwksException $e) {
            throw $e;
        } catch (\Exception $e) {
            throw new JwksException('Unable to load trusted JWKS', $e);
        }
        $this->cache?->set($this->cacheKey, $document, $this->ttl);
        $this->local = $document;
        $this->expiresAt = $now + $this->ttl;
        return $document;
    }

    private function validateDocument(mixed $document): array
    {
        if (!is_array($document) || !is_array($document['keys'] ?? null) || !array_is_list($document['keys'])) {
            throw new JwksException('JWKS response missing keys array');
        }
        $seen = [];
        foreach ($document['keys'] as $entry) {
            $kid = is_array($entry) ? ($entry['kid'] ?? null) : null;
            if (!is_string($kid) || trim($kid) === '') {
                continue;
            }
            if (isset($seen[$kid])) {
                throw new JwksException('Duplicate JWKS key identifier');
            }
            $seen[$kid] = true;
        }
        return $document;
    }

    private function fetchPsr18(): string
    {
        $request = $this->requestFactory->createRequest('GET', $this->jwksUri)->withHeader('Accept', 'application/json');
        $response = $this->httpClient->sendRequest($request);
        if ($response->getStatusCode() !== 200) {
            throw new JwksException('Trusted JWKS endpoint did not return success');
        }
        $stream = $response->getBody();
        $body = '';
        while (!$stream->eof()) {
            $chunk = $stream->read(min(8192, self::MAX_BYTES + 1 - strlen($body)));
            $body .= $chunk;
            if (strlen($body) > self::MAX_BYTES || ($chunk === '' && !$stream->eof())) {
                throw new JwksException('Invalid or oversized JWKS response');
            }
        }
        return $body;
    }

    private function fetchStream(): string
    {
        $http = ['timeout' => 5] + ($this->httpOptions['http'] ?? []);
        $ssl = ($this->httpOptions['ssl'] ?? []);
        $context = stream_context_create([
            'http' => ['method' => 'GET', 'header' => "Accept: application/json\r\n", 'follow_location' => 0] + $http,
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true] + $ssl,
        ]);
        $body = @file_get_contents($this->jwksUri, false, $context, 0, self::MAX_BYTES + 1);
        // The wrapper may return a 3xx body when redirects are disabled.
        $headers = function_exists('http_get_last_response_headers')
            ? http_get_last_response_headers()
            : ($http_response_header ?? []);
        $status = $headers[0] ?? '';
        if ($body === false || strlen($body) > self::MAX_BYTES || preg_match('/^HTTP\/\S+ 200(?: |$)/', $status) !== 1) {
            throw new JwksException('Invalid or oversized JWKS response');
        }
        return $body;
    }
}
