// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/logrusx"
)

func TestOIDCProviderDuplicateIDsRejected(t *testing.T) {
	provider := func(clientID string) map[string]any {
		return map[string]any{
			"id": "google", "provider": "google", "client_id": clientID,
			"client_secret": "s", "mapper_url": "https://example.org/mapper.jsonnet",
		}
	}
	_, err := config.New(context.Background(), logrusx.New("", ""), os.Stderr, &contextx.Default{},
		configx.WithValues(map[string]any{
			"dsn": "sqlite:///tmp/kratos-test.db",
			"identity": map[string]any{
				"schemas": []map[string]any{{"id": "default", "url": "https://example.org/schema.json"}},
			},
			"selfservice": map[string]any{
				"default_browser_return_url": "https://example.org/",
				"methods": map[string]any{
					"oidc": map[string]any{
						"config": map[string]any{
							"providers": []map[string]any{provider("a"), provider("b")},
						},
					},
				},
			},
			"secrets": map[string]any{
				"cipher":     []string{"secret-thirty-two-character-long"},
				"pagination": []string{"00000000-0000-4000-8000-000000000001"},
			},
		}),
		configx.DisableEnvLoading(),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate OIDC provider")
}

func TestSessionCapAndHasherMemoryDefaults(t *testing.T) {
	p := config.MustNew(t, logrusx.New("", ""), &contextx.Default{},
		configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"cipher":     []string{"secret-thirty-two-character-long"},
				"pagination": []string{"00000000-0000-4000-8000-000000000001"},
			},
		}),
		configx.SkipValidation(), configx.DisableEnvLoading())
	assert.Equal(t, 500, p.SessionMaxActivePerIdentity(context.Background()))
	assert.Equal(t, int64(256<<20), p.HasherMemoryLimit(context.Background()))
}
