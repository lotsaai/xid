// Copyright 2024 XID Contributors
// SPDX-License-Identifier: MIT
//
// Package xid - client construction and JWKS caching.

package xid

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// ClientOptions configures a Client instance.
type ClientOptions struct {
	// Issuer is the XID instance issuer URL, e.g. "https://xid.dev".
	// Required. Used to validate the JWT iss claim and to derive the JWKS endpoint.
	Issuer string

	// Audience is the resource audience, required for access token verification.
	Audience string

	// TenantID optionally pins verification to an exact tenant.
	TenantID string

	// WebhookSecret is the HMAC-SHA256 signing secret for webhook endpoints.
	// Accepts the svix "whsec_<base64>" format or a raw base64 string.
	WebhookSecret string

	// AuthorizedParties is an optional whitelist of allowed azp (authorized party)
	// values. When non-empty, tokens whose azp is not in this list are rejected.
	AuthorizedParties []string

	// ClockToleranceSec is the allowed clock skew in seconds for exp/nbf validation.
	// Defaults to 60 seconds, consistent with @xid-kit/backend.
	ClockToleranceSec int

	// CookieName reads the JWT from a Cookie header sent by a non-browser caller.
	// ML-DSA-65 access JWTs exceed browser per-cookie limits: never use it as a browser transport.
	// Empty disables cookie fallback; Authorization: Bearer is the only default.
	CookieName string

	// JWKSCacheTTL is how long fetched JWKS public keys are cached.
	// Defaults to 1 hour, consistent with the KV JWKS cache TTL in the server.
	JWKSCacheTTL time.Duration

	// HTTPClient is used for JWKS fetches.
	// When nil, a default client with a 10s timeout is used.
	HTTPClient *http.Client
}

const (
	defaultClockToleranceSec = 60
)

// Client is the XID server-side SDK entry point.
// Construct once with NewClient and reuse across requests (JWKS cache is shared).
type Client struct {
	opts       ClientOptions
	jwksCache  *jwksCache
	httpClient *http.Client
}

// NewClient constructs a Client with the given options.
// Issuer is required; token verification also requires Audience. Other fields have defaults.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Issuer == "" {
		return nil, fmt.Errorf("xid: Issuer must not be empty")
	}
	if opts.JWKSCacheTTL <= 0 {
		opts.JWKSCacheTTL = time.Hour
	}
	if opts.ClockToleranceSec <= 0 {
		opts.ClockToleranceSec = defaultClockToleranceSec
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{
		opts:       opts,
		jwksCache:  newJWKSCache(),
		httpClient: hc,
	}, nil
}

// jwksCache holds the parsed public key set fetched from /jwks, with TTL.
type jwksCache struct {
	mu              sync.Mutex
	keys            map[string]*mldsa65.PublicKey
	fetchedAt       time.Time
	lastMissRefresh time.Time
}

func newJWKSCache() *jwksCache {
	return &jwksCache{keys: make(map[string]*mldsa65.PublicKey)}
}

func (c *Client) verificationKey(ctx context.Context, kid string) (*mldsa65.PublicKey, error) {
	cache := c.jwksCache
	cache.mu.Lock()
	defer cache.mu.Unlock()

	stale := cache.fetchedAt.IsZero() || time.Since(cache.fetchedAt) >= c.opts.JWKSCacheTTL
	if !stale {
		if key := cache.keys[kid]; key != nil {
			return key, nil
		}
		if time.Since(cache.lastMissRefresh) < 5*time.Second {
			return nil, nil
		}
		cache.lastMissRefresh = time.Now()
	}
	keys, err := c.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}
	cache.keys, cache.fetchedAt = keys, time.Now()
	if keys[kid] == nil {
		cache.lastMissRefresh = cache.fetchedAt
	}
	return keys[kid], nil
}

// fetchJWKS fetches and parses the JWKS from issuer/jwks.
func (c *Client) fetchJWKS(ctx context.Context) (map[string]*mldsa65.PublicKey, error) {
	issuer, err := url.Parse(c.opts.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" {
		return nil, fmt.Errorf("xid: issuer must be a trusted HTTPS URL")
	}
	endpoint := strings.TrimRight(c.opts.Issuer, "/") + "/jwks"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("xid: build jwks request: %w", err)
	}
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("xid: fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("xid: jwks endpoint returned %d", resp.StatusCode)
	}
	const maxJWKS = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKS+1))
	if err != nil {
		return nil, fmt.Errorf("xid: read jwks body: %w", err)
	}

	if len(body) > maxJWKS {
		return nil, fmt.Errorf("xid: JWKS exceeded size limit")
	}
	var raw jwksResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("xid: parse jwks: %w", err)
	}

	result := make(map[string]*mldsa65.PublicKey, len(raw.Keys))
	seen := make(map[string]bool, len(raw.Keys))
	for _, k := range raw.Keys {
		if strings.TrimSpace(k.Kid) == "" {
			continue
		}
		if seen[k.Kid] {
			return nil, fmt.Errorf("xid: duplicate JWKS key identifier")
		}
		seen[k.Kid] = true
		pk, err := parseJWK(k)
		if err != nil {
			// Skip unrecognised key types (forward compatibility).
			continue
		}
		result[k.Kid] = pk
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("xid: jwks contained no usable keys")
	}
	return result, nil
}

// jwksResponse is the JSON shape of a JWKS endpoint response.
type jwksResponse struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kid    string          `json:"kid"`
	Kty    string          `json:"kty"`
	Alg    string          `json:"alg"`
	Pub    string          `json:"pub"`
	Use    json.RawMessage `json:"use,omitempty"`
	KeyOps json.RawMessage `json:"key_ops,omitempty"`
	Priv   json.RawMessage `json:"priv,omitempty"`
	D      json.RawMessage `json:"d,omitempty"`
}
