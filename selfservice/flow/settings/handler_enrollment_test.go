// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package settings_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp"
	stdtotp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/selfservice/flow/settings"
	"github.com/ory/kratos/text"
	"github.com/ory/x/configx"
)

// TestHandlerAAL2Enrollment covers forced AAL2 enrollment:
// session.whoami.required_aal=aal2 with an identity that has no second
// factor restricts settings to MFA-enrolling strategies instead of
// blocking it outright.
func TestHandlerAAL2Enrollment(t *testing.T) {
	ctx := context.Background()
	webauthn := config.ViperKeySelfServiceStrategyConfig + "." + string(identity.CredentialsTypeWebAuthn)
	conf, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValues(testhelpers.DefaultIdentitySchemaConfig("file://./stub/identity.schema.json")),
		configx.WithValues(testhelpers.MethodEnableConfig(identity.CredentialsTypePassword, true)),
		configx.WithValues(testhelpers.MethodEnableConfig(settings.StrategyProfile, true)),
		configx.WithValues(testhelpers.MethodEnableConfig(identity.CredentialsTypeTOTP, true)),
		configx.WithValues(testhelpers.MethodEnableConfig(identity.CredentialsTypeLookup, true)),
		configx.WithValues(testhelpers.MethodEnableConfig(identity.CredentialsTypePasskey, true)),
		configx.WithValues(map[string]any{
			webauthn + ".enabled":                                           true,
			webauthn + ".config.rp.display_name":                            "Ory Corp",
			webauthn + ".config.rp.id":                                      "localhost",
			webauthn + ".config.rp.origin":                                  "http://localhost:4455",
			config.ViperKeySessionWhoAmIAAL:                                 "aal2",
			config.ViperKeySelfServiceSettingsRequiredAAL:                   config.HighestAvailableAAL,
			config.ViperKeySelfServiceSettingsPrivilegedAuthenticationAfter: "5m",
		}),
	)

	publicTS, _ := testhelpers.NewKratosServer(t, reg)
	_ = testhelpers.NewSettingsUIFlowEchoServer(t, reg)
	_ = testhelpers.NewLoginUIFlowEchoServer(t, reg)
	_ = testhelpers.NewErrorTestServer(t, reg)

	newClient := func(t *testing.T, withMFA bool) (*http.Client, *identity.Identity) {
		t.Helper()
		email := testhelpers.RandomEmail()
		id := &identity.Identity{
			State:  identity.StateActive,
			Traits: []byte(`{"email":"` + email + `"}`),
			Credentials: map[identity.CredentialsType]identity.Credentials{
				identity.CredentialsTypePassword: {
					Type:        identity.CredentialsTypePassword,
					Config:      []byte(`{"hashed_password":"$pbkdf2-sha512$i=210000,l=64$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=$FWhvU3QKcLm6ijttVlNZ31UoOxv/YMWBtDb5uFEwojbkqthQflggqAFpsjkULXK3HZ23dLZX+XT3Fdgjjy6jjw=="}`),
					Identifiers: []string{email},
				},
			},
		}
		if withMFA {
			id.Credentials[identity.CredentialsTypeTOTP] = identity.Credentials{
				Type:        identity.CredentialsTypeTOTP,
				Config:      []byte(`{"totp_url":"otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512"}`),
				Identifiers: []string{email},
			}
		}
		return testhelpers.NewHTTPClientWithIdentitySessionCookie(ctx, t, reg, id), id
	}

	initFlow := func(t *testing.T, hc *http.Client) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest("GET", publicTS.URL+settings.RouteInitBrowserFlow, nil)
		require.NoError(t, err)
		req.Header.Set("Accept", "application/json")
		res, err := hc.Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res, body
	}

	submit := func(t *testing.T, hc *http.Client, flowBody []byte, payload map[string]any) (*http.Response, []byte) {
		t.Helper()
		if _, ok := payload["csrf_token"]; !ok {
			payload["csrf_token"] = gjson.GetBytes(flowBody, "ui.nodes.#(attributes.name==csrf_token).attributes.value").String()
		}
		encoded, err := json.Marshal(payload)
		require.NoError(t, err)
		action := gjson.GetBytes(flowBody, "ui.action").String()
		require.NotEmpty(t, action, "%s", flowBody)
		req, err := http.NewRequest("POST", action, bytes.NewReader(encoded))
		require.NoError(t, err)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		res, err := hc.Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res, body
	}

	assertEnrollmentFlow := func(t *testing.T, body []byte) {
		t.Helper()
		groups := map[string]bool{}
		for _, n := range gjson.GetBytes(body, "ui.nodes").Array() {
			groups[n.Get("group").String()] = true
		}
		for _, allowed := range []string{"totp", "lookup_secret", "webauthn"} {
			assert.True(t, groups[allowed], "group %s must be populated: %s", allowed, body)
		}
		for _, denied := range []string{"password", "profile", "passkey", "oidc", "code"} {
			assert.False(t, groups[denied], "group %s must not be populated in enrollment mode: %s", denied, body)
		}
		var found bool
		for _, m := range gjson.GetBytes(body, "ui.messages").Array() {
			if m.Get("id").Int() == int64(text.InfoSelfServiceSettingsAAL2EnrollmentRequired) {
				found = true
			}
		}
		assert.True(t, found, "enrollment message 1050024 must be present: %s", body)
	}

	t.Run("case=populate is restricted to MFA enrollment strategies", func(t *testing.T) {
		hc, _ := newClient(t, false)
		res, body := initFlow(t, hc)
		require.Equal(t, http.StatusOK, res.StatusCode, "%s", body)
		assertEnrollmentFlow(t, body)

		// Getting the flow applies the same restrictions.
		flowID := gjson.GetBytes(body, "id").String()
		req, err := http.NewRequest("GET", publicTS.URL+settings.RouteGetFlow+"?id="+flowID, nil)
		require.NoError(t, err)
		req.Header.Set("Accept", "application/json")
		res, err = hc.Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		body, err = io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, res.StatusCode, "%s", body)
		assertEnrollmentFlow(t, body)
	})

	t.Run("case=populate is not deadlocked when settings also requires aal2", func(t *testing.T) {
		conf.MustSet(ctx, config.ViperKeySelfServiceSettingsRequiredAAL, "aal2")
		t.Cleanup(func() {
			conf.MustSet(ctx, config.ViperKeySelfServiceSettingsRequiredAAL, config.HighestAvailableAAL)
		})
		hc, _ := newClient(t, false)
		res, body := initFlow(t, hc)
		require.Equal(t, http.StatusOK, res.StatusCode, "%s", body)
		assertEnrollmentFlow(t, body)
	})

	t.Run("case=submit of non-MFA strategies is rejected", func(t *testing.T) {
		hc, _ := newClient(t, false)
		res, body := initFlow(t, hc)
		require.Equal(t, http.StatusOK, res.StatusCode, "%s", body)

		for name, payload := range map[string]map[string]any{
			"profile":         {"method": "profile", "traits": map[string]any{"email": "new@example.com"}},
			"password":        {"method": "password", "password": "a-new-password-123"},
			"passkey remove":  {"method": "passkey", "passkey_remove": "abcd"},
			"webauthn remove": {"method": "webauthn", "webauthn_remove": "abcd"},
			"totp unlink":     {"method": "totp", "totp_unlink": true},
			"lookup disable":  {"method": "lookup_secret", "lookup_secret_disable": true},
		} {
			t.Run(name, func(t *testing.T) {
				res, body := submit(t, hc, body, payload)
				assert.Equal(t, http.StatusForbidden, res.StatusCode, "%s", body)
				assert.Equal(t, "session_aal2_enrollment_required", gjson.GetBytes(body, "error.id").String(), "%s", body)
			})
		}
	})

	t.Run("case=totp enrollment succeeds and lifts the restriction", func(t *testing.T) {
		hc, id := newClient(t, false)
		res, body := initFlow(t, hc)
		require.Equal(t, http.StatusOK, res.StatusCode, "%s", body)

		secret := gjson.GetBytes(body, "ui.nodes.#(attributes.id==totp_secret_key).attributes.text.context.secret").String()
		require.NotEmpty(t, secret, "%s", body)
		code, err := stdtotp.GenerateCodeCustom(secret, time.Now(), stdtotp.ValidateOpts{
			Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA512,
		})
		require.NoError(t, err)

		res, body = submit(t, hc, body, map[string]any{"method": "totp", "totp_code": code})
		require.Equal(t, http.StatusOK, res.StatusCode, "%s", body)
		assert.Equal(t, "success", gjson.GetBytes(body, "state").String(), "%s", body)

		// The identity now has a second factor and the session was upgraded,
		// so whoami (required_aal=aal2) passes.
		actual, err := reg.PrivilegedIdentityPool().GetIdentityConfidential(ctx, id.ID)
		require.NoError(t, err)
		_, ok := actual.GetCredentials(identity.CredentialsTypeTOTP)
		assert.True(t, ok, "totp credential must be stored")

		req, err := http.NewRequest("GET", publicTS.URL+"/sessions/whoami", nil)
		require.NoError(t, err)
		res, err = hc.Do(req)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		body, err = io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode, "%s", body)
		assert.Equal(t, "aal2", gjson.GetBytes(body, "authenticator_assurance_level").String(), "%s", body)
	})

	t.Run("case=identity with MFA gets step-up, not enrollment bypass", func(t *testing.T) {
		hc, _ := newClient(t, true)
		res, body := initFlow(t, hc)
		assert.Equal(t, http.StatusForbidden, res.StatusCode, "%s", body)
		assert.Equal(t, "session_aal2_required", gjson.GetBytes(body, "error.id").String(), "%s", body)
		assert.Contains(t, gjson.GetBytes(body, "redirect_browser_to").String(), "/self-service/login/browser")
	})
}
