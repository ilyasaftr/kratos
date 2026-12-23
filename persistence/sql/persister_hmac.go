// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
)

// hmacValue MACs a one-time code (login/registration/recovery/verification
// code or link token) for storage: HMAC-SHA-512 with a 64-byte
// HKDF-SHA-512-derived key and the full 64-byte tag, hex-encoded
// (CNSA-2.0-aligned). Plaintext codes are never persisted.
func (p *Persister) hmacValue(ctx context.Context, value string) string {
	return hmacValueWithSecret(value, p.r.Config().SecretsSession(ctx)[0])
}

func hmacValueWithSecret(value string, secret []byte) string {
	key, err := hkdf.Key(sha512.New, secret, nil, "kratos/one-time-code-hmac", 64)
	if err != nil {
		panic(err) // HKDF-SHA-512 with a 64-byte output cannot fail.
	}
	h := hmac.New(sha512.New, key)
	_, _ = h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil))
}
