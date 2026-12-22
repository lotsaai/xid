package xid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestSharedPQVectors(t *testing.T) {
	data, err := os.ReadFile("../../testdata/pq/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Issuer, Audience, Tenant string
		JWKS                     json.RawMessage
		Tokens                   map[string]string
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			t.Error("unexpected JWKS path")
		}
		requests++
		_, _ = w.Write(vectors.JWKS)
	}))
	defer server.Close()
	hc := *server.Client()
	upstream := hc.Transport
	hc.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		local, err := http.NewRequestWithContext(r.Context(), r.Method, server.URL+r.URL.Path, nil)
		if err != nil {
			return nil, err
		}
		if r.URL.Scheme != "https" || r.URL.Host != "issuer.example" {
			t.Fatal("unexpected JWKS trust source")
		}
		return upstream.RoundTrip(local)
	})
	client, err := NewClient(ClientOptions{Issuer: vectors.Issuer, Audience: vectors.Audience, TenantID: vectors.Tenant, HTTPClient: &hc})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ES256-access", "ES384-access", "ML-DSA-65-id"} {
		if _, err := client.VerifyAccessToken(context.Background(), vectors.Tokens[name]); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	if requests != 0 {
		t.Fatalf("disallowed headers contacted JWKS: %d", requests)
	}
	claims, err := client.VerifyAccessToken(context.Background(), vectors.Tokens["ML-DSA-65-access"])
	if err != nil || claims.Subject != "user-vector" || claims.TenantID != vectors.Tenant {
		t.Fatalf("PQ vector: claims=%v error=%v", claims, err)
	}
	client.opts.TenantID = "different-tenant"
	if _, err := client.VerifyAccessToken(context.Background(), vectors.Tokens["ML-DSA-65-access"]); err == nil || !strings.Contains(err.Error(), "tenant") {
		t.Fatalf("expected wrong-tenant rejection, got %v", err)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (fn transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
