// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package keysetpagination

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/nacl/secretbox"
)

// Tokens sealed with the pre-AEAD NaCl secretbox scheme must be rejected:
// the fallback that used to open them is gone.
func TestPageTokenRejectsLegacySecretbox(t *testing.T) {
	key := testKey(1)
	raw, err := json.Marshal(testToken())
	require.NoError(t, err)
	var nonce [24]byte
	_, err = rand.Read(nonce[:])
	require.NoError(t, err)
	sealed := secretbox.Seal(nonce[:], raw, &nonce, &key)
	_, err = ParsePageToken([][32]byte{key}, base64.URLEncoding.EncodeToString(sealed))
	require.ErrorIs(t, err, ErrInvalidPaginationToken())
}
