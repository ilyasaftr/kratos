// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash_test

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/hash"
	"github.com/ory/kratos/pkg"
)

func mkpw(t *testing.T, length int) []byte {
	pw := make([]byte, length)
	_, err := rand.Read(pw)
	require.NoError(t, err)
	return pw
}

func TestPbkdf2Hasher(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	_, reg := pkg.NewVeryFastRegistryWithoutDB(t)
	h := hash.NewHasherPbkdf2(reg)
	for _, pwLength := range []int{8, 16, 32, 64, 128} {
		t.Run(fmt.Sprintf("length=%dchars", pwLength), func(t *testing.T) {
			t.Parallel()
			pw := mkpw(t, pwLength)
			hs, err := h.Generate(ctx, pw)
			require.NoError(t, err)
			assert.NotEqual(t, pw, hs)
			assert.True(t, strings.HasPrefix(string(hs), "$pbkdf2-sha512$i="), "%s", hs)
			assert.True(t, h.Understands(hs))
			require.NoError(t, hash.Compare(ctx, pw, hs))

			mod := make([]byte, len(pw))
			copy(mod, pw)
			mod[len(pw)-1] = ^pw[len(pw)-1]
			require.Error(t, hash.Compare(ctx, mod, hs))
		})
	}
}

// Legacy and middle-tier hash formats are rejected fail-closed, even when
// the password is correct for that format. (Rejection fixtures only.)
func TestCompareRejectsLegacyFormats(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	legacy := map[string]string{
		"bcrypt":        "$2a$12$o6hx.Wog/wvFSkT/Bp/6DOxCtLRTDj7lm9on9suF/WaCGNVHbkfL6",
		"argon2id":      "$argon2id$v=19$m=32,t=2,p=4$cm94YnRVOW5jZzFzcVE4bQ$MNzk5BtR2vUhrp6qQEjRNw",
		"argon2i":       "$argon2i$v=19$m=65536,t=3,p=4$kk51rW/vxIVCYn+EG4kTSg$NyT88uraJ6im6dyha/M5jhXvpqlEdlS/9fEm7ScMb8c",
		"scrypt":        "$scrypt$ln=16384,r=8,p=1$2npRo7P03Mt8keSoMbyD/tKFWyUzjiQf2svUaNDSrhA=$MiCzNcIplSMqSBrm4HckjYqYhaVPPjTARTzwB1cVNYE=",
		"pbkdf2-sha256": "$pbkdf2-sha256$i=100000,l=32$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdA$aGFzaA",
		"pbkdf2-sha1":   "$pbkdf2-sha1$i=100000,l=32$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdA$aGFzaA",
		"md5":           "$md5$5f4dcc3b5aa765d61d8327deb882cf99",
		"unknown":       "$unknown$12$o6hx.Wog/wvFSkT/Bp/6DOxCtLRTDj7lm9on9suF/WaCGNVHbkfL6",
	}
	for name, hs := range legacy {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Error(t, hash.Compare(ctx, []byte("test"), []byte(hs)))
			assert.Error(t, hash.ValidateImportedHash([]byte(hs)))
		})
	}
}
