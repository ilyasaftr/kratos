// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"

	"github.com/gofrs/uuid"

	"github.com/ory/kratos/x"
)

// HashToken returns the SHA-512 hex digest under which a session or logout
// token is stored. Plaintext tokens are never persisted
// (CNSA-2.0-aligned); lookup hashes the presented token and compares
// digests.
func HashToken(token string) string {
	sum := sha512.Sum512([]byte(token))
	return hex.EncodeToString(sum[:])
}

// deriveKey expands a configured secret into a 64-byte HMAC-SHA-512 key
// for a single purpose, so every MAC in this package uses a full-length
// key even when the configured secret is shorter. Operators should still
// configure secrets of at least 64 characters.
func deriveKey(secret []byte, purpose string) []byte {
	key, err := hkdf.Key(sha512.New, secret, nil, purpose, 64)
	if err != nil {
		panic(err) // HKDF-SHA-512 with a 64-byte output cannot fail.
	}
	return key
}

// DeriveLogoutToken deterministically derives the logout token for a
// session from a server secret. Only its SHA-512 hash is stored, so the
// plaintext can be re-derived for the browser logout flow without ever
// persisting it.
func DeriveLogoutToken(secret []byte, sessionID uuid.UUID) string {
	mac := hmac.New(sha512.New, deriveKey(secret, "kratos/logout-token"))
	mac.Write([]byte(sessionID.String()))
	return x.OryLogoutToken + hex.EncodeToString(mac.Sum(nil))[:32]
}
