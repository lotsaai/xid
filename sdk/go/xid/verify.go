// Copyright 2024 XID Contributors
// SPDX-License-Identifier: MIT
//
// JWT verification and request authentication.

package xid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
)

// Claims holds the standard and XID-extended claims from an access token.
// Corresponds to OIDC Core + XID extensions (see docs/design/03-oidc-oauth.md).
type Claims struct {
	jwt.RegisteredClaims

	// Standard OIDC/OAuth2 claims
	ClientID string   `json:"client_id,omitempty"`
	Scope    string   `json:"scope,omitempty"`
	AMR      []string `json:"amr,omitempty"`
	ACR      string   `json:"acr,omitempty"`

	// azp: authorized party (the client that was issued the token)
	AuthorizedParty string `json:"azp,omitempty"`

	// XID extension claims
	OrgID    string `json:"org_id,omitempty"`
	OrgSlug  string `json:"org_slug,omitempty"`
	TenantID string `json:"tenant_id"`
}

// IsGuest reports whether this token belongs to an anonymous guest user.
// The platform marks guest sessions with the "guest" value in the amr claim;
// a converted (registered) user token no longer carries it. amr plays no role
// in signature validation, so a missing or empty amr yields false.
func (c *Claims) IsGuest() bool {
	for _, m := range c.AMR {
		if m == "guest" {
			return true
		}
	}
	return false
}

// AuthState represents the authentication outcome of a request.
type AuthState struct {
	// Authenticated is true when the JWT was valid and claims are trustworthy.
	Authenticated bool

	// Claims holds the verified token payload. Only valid when Authenticated is true.
	Claims *Claims

	// Reason is a short, non-sensitive description of why authentication failed.
	// Suitable for server-side logs; never returned to clients.
	Reason string
}

// VerifyAccessToken validates a raw XID access token string.
//
// Steps:
//  1. Parse JWT header to read kid and alg.
//  2. Reject unsupported algorithms (alg whitelist; rejects "none"/HS*).
//  3. Fetch the matching public key from the JWKS cache (refresh on miss).
//  4. Verify signature, exp/nbf (with configured clock tolerance), iss, and aud.
//  5. Verify azp against AuthorizedParties when configured.
//
// Returns *Claims or a descriptive error.
func (c *Client) VerifyAccessToken(ctx context.Context, tokenStr string) (*Claims, error) {
	if tokenStr == "" {
		return nil, &SDKError{Code: ErrCodeTokenMissing, Message: "token is empty"}
	}

	invalid := func(message string) (*Claims, error) {
		return nil, &SDKError{Code: ErrCodeTokenInvalid, Message: message}
	}
	if strings.TrimSpace(c.opts.Audience) == "" {
		return invalid("resource audience is required")
	}
	parts := strings.SplitN(tokenStr, ".", 4)
	if len(parts) != 3 {
		return invalid("invalid compact JWT")
	}
	rawHeader, err := decodeSegment(parts[0])
	if err != nil {
		return invalid("invalid JWT header encoding")
	}
	header, err := uniqueObject(rawHeader)
	if err != nil || len(header) != 3 {
		return invalid("invalid access token header")
	}
	var alg, kid, typ string
	if json.Unmarshal(header["alg"], &alg) != nil || alg != mlDSA65 {
		return invalid("unsupported JWT algorithm; expected ML-DSA-65")
	}
	if json.Unmarshal(header["kid"], &kid) != nil || strings.TrimSpace(kid) == "" ||
		json.Unmarshal(header["typ"], &typ) != nil || (typ != "at+jwt" && typ != "application/at+jwt") {
		return invalid("invalid access token header")
	}
	payload, payloadErr := decodeSegment(parts[1])
	signature, sigErr := decodeSegment(parts[2])
	if payloadErr != nil || sigErr != nil || len(signature) != mldsa65.SignatureSize {
		return invalid("invalid JWT payload or signature encoding")
	}

	key, err := c.verificationKey(ctx, kid)
	if err != nil {
		return nil, &SDKError{Code: ErrCodeJWKSFetchFailed, Message: "failed to fetch JWKS", Cause: err}
	}
	if key == nil || !mldsa65.Verify(key, []byte(parts[0]+"."+parts[1]), nil, signature) {
		return invalid("JWT signature verification failed")
	}

	fields, err := uniqueObject(payload)
	if err != nil {
		return invalid("invalid JWT claims object")
	}
	for name := range fields {
		lower := strings.ToLower(name)
		switch lower {
		case "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "scope", "amr", "acr", "azp", "org_id", "org_slug", "tenant_id", "cnf":
			if lower != name {
				return invalid("noncanonical JWT claim name")
			}
		}
	}
	for _, name := range []string{"exp", "iat", "nbf"} {
		var number *float64
		if json.Unmarshal(fields[name], &number) != nil || number == nil || math.Abs(*number) > 1<<53-1 {
			return invalid("invalid JWT numeric date")
		}
	}
	if _, hasConfirmation := fields["cnf"]; hasConfirmation {
		return invalid("sender-constrained tokens require proof of possession")
	}
	claims := &Claims{}
	if json.Unmarshal(payload, claims) != nil || strings.TrimSpace(claims.Subject) == "" ||
		strings.TrimSpace(claims.TenantID) == "" || (c.opts.TenantID != "" && claims.TenantID != c.opts.TenantID) {
		return invalid("invalid JWT subject, tenant or claims")
	}
	if claims.ExpiresAt == nil || claims.IssuedAt == nil || claims.NotBefore == nil ||
		!claims.ExpiresAt.After(claims.IssuedAt.Time) || !claims.ExpiresAt.After(claims.NotBefore.Time) {
		return invalid("invalid JWT lifetime")
	}
	for _, audience := range claims.Audience {
		if strings.TrimSpace(audience) == "" {
			return invalid("invalid JWT audience")
		}
	}
	validator := jwt.NewValidator(
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
		jwt.WithLeeway(time.Duration(c.opts.ClockToleranceSec)*time.Second),
		jwt.WithIssuer(c.opts.Issuer), jwt.WithAudience(c.opts.Audience),
	)
	if err := validator.Validate(claims); err != nil {
		return nil, &SDKError{Code: ErrCodeTokenInvalid, Message: "token validation failed", Cause: err}
	}

	if err := c.checkAuthorizedParty(claims); err != nil {
		return nil, err
	}

	return claims, nil
}

// checkAuthorizedParty validates azp against the configured AuthorizedParties whitelist.
func (c *Client) checkAuthorizedParty(claims *Claims) error {
	if len(c.opts.AuthorizedParties) == 0 {
		return nil
	}
	for _, ap := range c.opts.AuthorizedParties {
		if claims.AuthorizedParty == ap {
			return nil
		}
	}
	return &SDKError{
		Code:    ErrCodeTokenInvalid,
		Message: fmt.Sprintf("azp %q not in authorized parties", claims.AuthorizedParty),
	}
}

func uniqueObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, errors.New("invalid JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := name.(string)
		if !ok {
			return nil, errors.New("invalid JSON member name")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errors.New("duplicate JSON member")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	return fields, nil
}

// AuthenticateRequest extracts and verifies a JWT from an HTTP request.
//
// Token lookup order:
//  1. Authorization: Bearer <token>
//  2. The cookie named by CookieName, if set (non-browser Cookie header compatibility only)
//
// Always returns AuthState; authentication failures are captured in Reason rather than
// returned as an error, so the caller can serve a 401 without a second error check.
func (c *Client) AuthenticateRequest(ctx context.Context, r *http.Request) AuthState {
	tokenStr, _ := extractToken(r, c.opts.CookieName)
	if tokenStr == "" {
		return AuthState{Authenticated: false, Reason: "no_token"}
	}

	claims, err := c.VerifyAccessToken(ctx, tokenStr)
	if err != nil {
		var sdkErr *SDKError
		reason := "token_invalid"
		if e, ok := err.(*SDKError); ok {
			sdkErr = e
			reason = sdkErr.Code
		}
		return AuthState{Authenticated: false, Reason: reason}
	}
	return AuthState{Authenticated: true, Claims: claims}
}

// extractToken extracts a raw JWT string from the Authorization header or a named cookie.
// Returns (token, source) where source is "header" or "cookie".
func extractToken(r *http.Request, cookieName string) (string, string) {
	if auth := r.Header.Get("Authorization"); auth != "" {
		const prefix = "Bearer "
		if strings.HasPrefix(auth, prefix) {
			tok := strings.TrimSpace(auth[len(prefix):])
			if tok != "" {
				return tok, "header"
			}
		}
	}
	if cookieName != "" {
		if cookie, err := r.Cookie(cookieName); err == nil && cookie.Value != "" {
			return cookie.Value, "cookie"
		}
	}
	return "", ""
}

// Middleware returns a standard net/http handler middleware.
// On success, *Claims is stored in the request context (retrieve with ClaimsFromContext).
// On failure, onUnauthorized is called (defaults to a plain 401 response).
//
// Example:
//
//	mux.Handle("/api/", client.Middleware(apiHandler, nil))
func (c *Client) Middleware(next http.Handler, onUnauthorized func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := c.AuthenticateRequest(r.Context(), r)
		if !state.Authenticated {
			if onUnauthorized != nil {
				onUnauthorized(w, r)
			} else {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			}
			return
		}
		ctx := context.WithValue(r.Context(), claimsContextKey{}, state.Claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ClaimsFromContext retrieves *Claims injected by Middleware.
// Returns nil if the context has no claims (e.g., the request didn't pass through Middleware).
func ClaimsFromContext(ctx context.Context) *Claims {
	v, _ := ctx.Value(claimsContextKey{}).(*Claims)
	return v
}

// claimsContextKey is a private context key type to avoid collisions with other packages.
type claimsContextKey struct{}
