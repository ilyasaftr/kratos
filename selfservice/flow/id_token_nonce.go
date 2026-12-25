// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
)

// Server-issued ID token nonces for native (API) login and registration
// flows, gated by feature_flags.oidc_server_issued_id_token_nonce
// (default off). The plaintext nonce is returned once, in the flow
// creation response; only its SHA-512 hex hash is persisted on the flow.
// The client passes the nonce to the OpenID Connect provider, and the
// submitted ID token is accepted only if its nonce claim hashes to the
// stored value, exactly once (see the used_nonces replay table).
//
// Browser flows never get a server-issued nonce: the browser redirect
// flow does not submit a client-obtained ID token, so there is no nonce
// for the client to carry to the provider.

// IssueIDTokenNonce returns a fresh server-issued nonce and the SHA-512
// hex hash to persist on the flow.
func IssueIDTokenNonce() (nonce, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	nonce = base64.RawURLEncoding.EncodeToString(raw)
	return nonce, HashIDTokenNonce(nonce), nil
}

// HashIDTokenNonce returns the SHA-512 hex digest under which a
// server-issued nonce is stored on a flow and in the used_nonces replay
// table.
func HashIDTokenNonce(nonce string) string {
	sum := sha512.Sum512([]byte(nonce))
	return hex.EncodeToString(sum[:])
}
