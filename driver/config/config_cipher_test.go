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

	t.Run("case=stub config with xchacha20-poly1305 and a cipher secret is accepted", func(t *testing.T) {
		t.Parallel()
		c, err := newConfig(nil)
		require.NoError(t, err)
		assert.Equal(t, "xchacha20-poly1305", c.CipherAlgorithm(ctx))
	})

	t.Run("case=noop without explicit opt-in is rejected", func(t *testing.T) {
		t.Parallel()
		_, err := newConfig(map[string]interface{}{
			config.ViperKeyCipherAlgorithm: "noop",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "allow_insecure_noop")
	})

	t.Run("case=noop with explicit opt-in is accepted", func(t *testing.T) {
		t.Parallel()
		c, err := newConfig(map[string]interface{}{
			config.ViperKeyCipherAlgorithm:         "noop",
			config.ViperKeyCipherAllowInsecureNoop: true,
		})
		require.NoError(t, err)
		assert.True(t, c.CipherAllowInsecureNoop(ctx))
	})

	t.Run("case=real algorithm without a usable cipher secret is rejected", func(t *testing.T) {
		t.Parallel()
		_, err := newConfig(map[string]interface{}{
			config.ViperKeyCipherAlgorithm: "aes",
			config.ViperKeySecretsCipher:   []string{"too-short"},
		})
		require.Error(t, err)
	})

	t.Run("case=default algorithm is xchacha20-poly1305", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "xchacha20-poly1305", config.DefaultCipherAlgorithm)
	})
}
