// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/embedx"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/logrusx"
)

func TestPasskeyAAL2Config(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	p := config.MustNew(t, logrusx.New("", ""), &contextx.Default{}, configx.SkipValidation())
	assert.Equal(t, config.PasskeyAAL2Never, p.PasskeyAAL2(ctx),
		"passkey AAL2 must default to never when unset")

	p.MustSet(ctx, config.ViperKeyPasskeyAAL2, config.PasskeyAAL2IfUserVerified)
	assert.Equal(t, config.PasskeyAAL2IfUserVerified, p.PasskeyAAL2(ctx))

	p.MustSet(ctx, config.ViperKeyPasskeyAAL2, config.PasskeyAAL2Never)
	assert.Equal(t, config.PasskeyAAL2Never, p.PasskeyAAL2(ctx))

	// A value that slipped past schema validation must fail closed to
	// never, not silently enable AAL2.
	p.MustSet(ctx, config.ViperKeyPasskeyAAL2, "always")
	assert.Equal(t, config.PasskeyAAL2Never, p.PasskeyAAL2(ctx))
}

func TestWebAuthnRejectCrossOriginConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	p := config.MustNew(t, logrusx.New("", ""), &contextx.Default{}, configx.SkipValidation(),
		configx.WithValues(map[string]any{
			config.ViperKeyPasskeyRPID:       "example.com",
			config.ViperKeyPasskeyRPOrigins:  []string{"https://example.com"},
			config.ViperKeyWebAuthnRPID:      "example.com",
			config.ViperKeyWebAuthnRPOrigins: []string{"https://example.com"},
		}))

	// Secure by default in this fork: cross-origin WebAuthn ceremonies are
	// rejected unless the operator explicitly turns the flag off.
	assert.True(t, p.WebAuthnRejectCrossOrigin(ctx),
		"webauthn_reject_cross_origin must default to true when unset")
	assert.False(t, p.PasskeyConfig(ctx).RPAllowCrossOrigin)
	assert.False(t, p.WebAuthnConfig(ctx).RPAllowCrossOrigin)

	p.MustSet(ctx, config.ViperKeyFeatureFlagWebAuthnRejectCrossOrigin, false)
	assert.False(t, p.WebAuthnRejectCrossOrigin(ctx))
	assert.True(t, p.PasskeyConfig(ctx).RPAllowCrossOrigin)
	assert.True(t, p.WebAuthnConfig(ctx).RPAllowCrossOrigin)

	p.MustSet(ctx, config.ViperKeyFeatureFlagWebAuthnRejectCrossOrigin, true)
	assert.True(t, p.WebAuthnRejectCrossOrigin(ctx))
	assert.False(t, p.PasskeyConfig(ctx).RPAllowCrossOrigin)
	assert.False(t, p.WebAuthnConfig(ctx).RPAllowCrossOrigin)
}

func TestWebAuthnConfigSchema(t *testing.T) {
	t.Parallel()

	var schema map[string]any
	require.NoError(t, json.Unmarshal(embedx.ConfigSchema, &schema))

	get := func(path ...string) map[string]any {
		t.Helper()
		cur := schema
		for _, key := range path {
			next, ok := cur[key].(map[string]any)
			require.True(t, ok, "schema path %v missing at %q", path, key)
			cur = next
		}
		return cur
	}

	passkeyConfig := get("properties", "selfservice", "properties", "methods",
		"properties", "passkey", "properties", "config")
	assert.Equal(t, false, passkeyConfig["additionalProperties"])

	aal2 := get("properties", "selfservice", "properties", "methods",
		"properties", "passkey", "properties", "config", "properties", "aal2")
	assert.Equal(t, "string", aal2["type"])
	assert.Equal(t, []any{"never", "if_user_verified"}, aal2["enum"])
	assert.Equal(t, "never", aal2["default"])
	assert.Contains(t, aal2["description"], "user verification")
	assert.Contains(t, aal2["description"], "ES256")
	assert.Contains(t, aal2["description"], "ML-DSA-87")

	flag := get("properties", "feature_flags", "properties", "webauthn_reject_cross_origin")
	assert.Equal(t, "boolean", flag["type"])
	assert.Equal(t, true, flag["default"])
}
