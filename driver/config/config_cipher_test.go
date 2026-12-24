// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"context"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/logrusx"
)

func TestCipherConfigValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	newConfig := func(values map[string]interface{}) (*config.Config, error) {
		return config.New(ctx, logrusx.New("", ""), io.Discard, &contextx.Default{},
			configx.WithConfigFiles("stub/.kratos.yaml"),
			configx.WithValues(values),
			configx.WithContext(ctx),
		)
	}

	t.Run("case=stub config with aes and a cipher secret is accepted", func(t *testing.T) {
		t.Parallel()
		c, err := newConfig(nil)
		require.NoError(t, err)
		assert.Equal(t, "aes", c.CipherAlgorithm(ctx))
	})

	// Plaintext and ChaCha-family ciphers are refused fail-closed; there is
	// no opt-in.
	for _, alg := range []string{"noop", "xchacha20-poly1305", "chacha20-poly1305"} {
		t.Run("case="+alg+" is rejected", func(t *testing.T) {
			t.Parallel()
			_, err := newConfig(map[string]interface{}{
				config.ViperKeyCipherAlgorithm: alg,
			})
			require.Error(t, err)
		})
	}

	t.Run("case=aes without a usable cipher secret is rejected", func(t *testing.T) {
		t.Parallel()
		_, err := newConfig(map[string]interface{}{
			config.ViperKeyCipherAlgorithm: "aes",
			config.ViperKeySecretsCipher:   []string{"too-short"},
		})
		require.Error(t, err)
	})

	t.Run("case=aes with a 64-character cipher secret is accepted", func(t *testing.T) {
		t.Parallel()
		c, err := newConfig(map[string]interface{}{
			config.ViperKeyCipherAlgorithm: "aes",
			config.ViperKeySecretsCipher:   []string{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		})
		require.NoError(t, err)
		assert.Len(t, c.SecretsCipher(ctx), 1)
	})

	t.Run("case=default algorithm is aes (AES-256-GCM)", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "aes", config.DefaultCipherAlgorithm)
	})
}
