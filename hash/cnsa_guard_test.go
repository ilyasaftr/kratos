// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/hash"
)

// TestCNSAHashFormatGuard pins PBKDF2-HMAC-SHA-512 as the only password
// hash format. A rebase restoring bcrypt/argon2/scrypt or a weaker
// PBKDF2 digest must fail here.
func TestCNSAHashFormatGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	assert.True(t, hash.IsPbkdf2Hash([]byte("$pbkdf2-sha512$i=210000,l=64$c2FsdA$aGFzaA")))
	for _, foreign := range []string{
		"$pbkdf2-sha256$i=600000,l=32$c2FsdA$aGFzaA",
		"$pbkdf2-sha1$i=100000,l=20$c2FsdA$aGFzaA",
		"$2a$10$bcryptbcryptbcryptbcryptbcryptbcryptbcryptbcry",
		"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
		"$scrypt$ln=15,r=8,p=1$c2FsdA$aGFzaA",
		"plaintext",
		"",
	} {
		assert.False(t, hash.IsPbkdf2Hash([]byte(foreign)), foreign)
		err := hash.Compare(ctx, []byte("password"), []byte(foreign))
		require.Error(t, err, foreign)
		assert.NotErrorIs(t, err, hash.ErrHashingBusy, foreign)
	}
}
