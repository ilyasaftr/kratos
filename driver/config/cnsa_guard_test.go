// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
)

// TestCNSACryptoDefaultsGuard pins the CNSA-2.0-aligned crypto defaults
// that diverge from upstream Ory. A rebase that silently flips any of
// these back to the upstream default (xchacha20-poly1305 cipher, weaker
// PBKDF2 parameters, a shorter passkey ladder) must fail here first.
func TestCNSACryptoDefaultsGuard(t *testing.T) {
	t.Parallel()

	// At-rest cipher: AES-256-GCM only, never xchacha20-poly1305/noop.
	assert.Equal(t, "aes", config.DefaultCipherAlgorithm)
	assert.Equal(t, 32, config.MinCipherSecretLength)
	keys := config.ToCipherSecrets([]string{"0123456789abcdef0123456789abcdef"})
	require.Len(t, keys, 1)
	assert.Len(t, keys[0], 32, "derived cipher key must be 256 bit")
	assert.Empty(t, config.ToCipherSecrets([]string{"too-short"}),
		"short cipher secrets must be dropped so validation fails closed")

	// Password hashing: PBKDF2-HMAC-SHA-512 parameters.
	assert.Equal(t, "pbkdf2", config.DefaultPasswordHashingAlgorithm)
	assert.Equal(t, uint32(210_000), config.Pbkdf2DefaultIterations)
	assert.Equal(t, uint32(32), config.Pbkdf2DefaultSaltLength)
	assert.Equal(t, uint32(64), config.Pbkdf2DefaultKeyLength)

	// Passkey/WebAuthn registration ladder, strongest first:
	// ML-DSA-87/65/44, ES512, ES384, EdDSA, ES256, RS256.
	ladder := make([]int64, len(config.DefaultCredentialParameters))
	for i, alg := range config.DefaultCredentialParameters {
		ladder[i] = int64(alg)
	}
	assert.Equal(t, []int64{-50, -49, -48, -36, -35, -8, -7, -257}, ladder)
	for _, alg := range ladder {
		assert.True(t, config.IsAllowedCredentialAlgorithm(alg), "alg %d", alg)
	}
	// Nothing outside the ladder may be offered or accepted.
	for _, alg := range []int64{-47, -46, -45, -44, -43, -42, -41, -40, -39, -38, -37, -34, -33, -32, -31, -30, -29, -28, -27, -26, -25, -24, -23, -22, -21, -20, -19, -18, -17, -16, -15, -14, -13, -12, -11, -10, -9, -6, -5, -4, -3, -2, -1, 0, 1, -258, -259, -260, -261, -262} {
		assert.False(t, config.IsAllowedCredentialAlgorithm(alg), "alg %d must stay rejected", alg)
	}
}
