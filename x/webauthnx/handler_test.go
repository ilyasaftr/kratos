// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package webauthnx_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/x/webauthnx"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/httprouterx"
	"github.com/ory/x/logrusx"
)

type relatedOriginsDeps struct{ conf *config.Config }

func (d relatedOriginsDeps) Config() *config.Config { return d.conf }

func TestWebAuthnRelatedOrigins(t *testing.T) {
	t.Parallel()

	method := func(name string, enabled bool, origins []string) map[string]any {
		base := config.ViperKeySelfServiceStrategyConfig + "." + name
		return map[string]any{
			base + ".enabled":                enabled,
			base + ".config.rp.display_name": "Example",
			base + ".config.rp.id":           "example.com",
			base + ".config.rp.origins":      origins,
		}
	}
	merge := func(maps ...map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range maps {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}

	for _, tc := range []struct {
		name   string
		values map[string]any
		expect []string
	}{
		{
			name: "union of passkey and webauthn origins, deduplicated",
			values: merge(
				method("passkey", true, []string{"https://example.com", "https://auth.example.com"}),
				method("webauthn", true, []string{"https://auth.example.com", "https://login.example.com"}),
			),
			expect: []string{"https://example.com", "https://auth.example.com", "https://login.example.com"},
		},
		{
			name: "disabled webauthn origins are excluded",
			values: merge(
				method("passkey", true, []string{"https://example.com"}),
				method("webauthn", false, []string{"https://login.example.com"}),
			),
			expect: []string{"https://example.com"},
		},
		{
			name: "disabled passkey origins are excluded",
			values: merge(
				method("passkey", false, []string{"https://example.com"}),
				method("webauthn", true, []string{"https://login.example.com"}),
			),
			expect: []string{"https://login.example.com"},
		},
		{
			name: "no method enabled returns an empty list",
			values: merge(
				method("passkey", false, []string{"https://example.com"}),
				method("webauthn", false, []string{"https://login.example.com"}),
			),
			expect: []string{},
		},
	} {
		t.Run("case="+tc.name, func(t *testing.T) {
			t.Parallel()
			conf := config.MustNew(t, logrusx.New("", ""), &contextx.Default{},
				configx.SkipValidation(), configx.WithValues(tc.values))

			router := httprouterx.NewRouterPublic()
			webauthnx.RegisterWebauthnRoute(router, relatedOriginsDeps{conf: conf})

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, webauthnx.RelatedOriginsURL, nil))

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			assert.Equal(t, "*", rec.Header().Get("Access-Control-Allow-Origin"))

			var body struct {
				Origins []string `json:"origins"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			assert.Equal(t, tc.expect, body.Origins)
		})
	}

	t.Run("case=webauthn script route still served", func(t *testing.T) {
		t.Parallel()
		conf := config.MustNew(t, logrusx.New("", ""), &contextx.Default{}, configx.SkipValidation())
		router := httprouterx.NewRouterPublic()
		webauthnx.RegisterWebauthnRoute(router, relatedOriginsDeps{conf: conf})

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, webauthnx.ScriptURL, nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "text/javascript; charset=UTF-8", rec.Header().Get("Content-Type"))
	})
}
