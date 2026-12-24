// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/hash"
)

func TestCompareRejectsExtremeHashParameters(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cases := []struct{ name, hash string }{
		{name: "pbkdf2 iterations too large", hash: "$pbkdf2-sha512$i=10000001,l=64$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdA$aGFzaA"},
		{name: "pbkdf2 key length too large", hash: "$pbkdf2-sha512$i=210000,l=129$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdA$aGFzaA"},
		{name: "pbkdf2 zero iterations", hash: "$pbkdf2-sha512$i=0,l=64$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdA$aGFzaA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := hash.Compare(ctx, []byte("test"), []byte(tc.hash))
			require.Error(t, err)
			assert.ErrorIs(t, err, hash.ErrHashParametersOutOfBounds)
			assert.Error(t, hash.ValidateImportedHash([]byte(tc.hash)))
		})
	}
}

func TestValidateImportedHashAcceptsPbkdf2Sha512(t *testing.T) {
	t.Parallel()
	// Generated with PBKDF2-HMAC-SHA-512, i=210000, l=64; format check only.
	hs := "$pbkdf2-sha512$i=210000,l=64$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdHNhbHQ$" +
		"aGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaA"
	require.NoError(t, hash.ValidateImportedHash([]byte(hs)))
}
