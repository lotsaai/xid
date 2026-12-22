// Copyright 2024 XID Contributors
// SPDX-License-Identifier: MIT

package xid

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const mlDSA65 = "ML-DSA-65"

func decodeSegment(text string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("empty base64url segment")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != text {
		return nil, errors.New("invalid canonical base64url segment")
	}
	return decoded, nil
}

func parseJWK(k jwk) (*mldsa65.PublicKey, error) {
	if k.Kty != "AKP" || k.Alg != mlDSA65 || strings.TrimSpace(k.Kid) == "" || len(k.Priv) != 0 || len(k.D) != 0 {
		return nil, errors.New("expected a public ML-DSA-65 AKP key")
	}
	if len(k.Use) != 0 {
		var use string
		if json.Unmarshal(k.Use, &use) != nil || use != "sig" {
			return nil, errors.New("incompatible JWK use")
		}
	}
	if len(k.KeyOps) != 0 {
		var operations []string
		if json.Unmarshal(k.KeyOps, &operations) != nil || len(operations) != 1 || operations[0] != "verify" {
			return nil, errors.New("incompatible JWK operations")
		}
	}
	raw, err := decodeSegment(k.Pub)
	if err != nil || len(raw) != mldsa65.PublicKeySize {
		return nil, errors.New("invalid ML-DSA-65 public key encoding")
	}
	key := new(mldsa65.PublicKey)
	if err := key.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	return key, nil
}
