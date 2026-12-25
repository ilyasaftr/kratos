// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oidc_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/ory/herodot"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/persistence"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/flow/registration"
	"github.com/ory/kratos/selfservice/strategy/oidc"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/sqlxx"
)

// nonceTestProvider is an ID token verifier with Google-style nonce
// skipping: in legacy mode an ID token without a nonce claim is
// accepted. Server-issued nonce mode must not let it skip.
type nonceTestProvider struct {
	claims *oidc.Claims
}

func (p *nonceTestProvider) Config() *oidc.Configuration {
	return &oidc.Configuration{Provider: "google", ID: "google", ClientID: "client"}
}

func (p *nonceTestProvider) Verify(_ context.Context, _ string) (*oidc.Claims, error) {
	return p.claims, nil
}

func (p *nonceTestProvider) CanSkipNonce(c *oidc.Claims) bool { return c.Nonce == "" }

var (
	_ oidc.IDTokenVerifier        = new(nonceTestProvider)
	_ oidc.NonceValidationSkipper = new(nonceTestProvider)
)

func nonceClaims(nonce string) *oidc.Claims {
	return &oidc.Claims{
		Issuer:  "https://accounts.google.com",
		Subject: "subject-1",
		Nonce:   nonce,
	}
}

func loginFlowWithNonce(nonce string) *login.Flow {
	return &login.Flow{
		Type:             flow.TypeAPI,
		ExpiresAt:        time.Now().Add(10 * time.Minute),
		IDTokenNonceHash: sqlxx.NullString(flow.HashIDTokenNonce(nonce)),
	}
}

func requireNonceError(t *testing.T, err error, reason string) {
	t.Helper()
	var herr *herodot.DefaultError
	require.ErrorAs(t, err, &herr)
	assert.Contains(t, herr.ReasonField, reason)
}

func processNonceToken(t *testing.T, strat *oidc.Strategy, flagOn bool, provider *nonceTestProvider, clientNonce string, f *login.Flow) error {
	t.Helper()
	ctx := contextx.WithConfigValue(t.Context(), config.ViperKeyOIDCServerIssuedIDTokenNonce, flagOn)
	r := httptest.NewRequest("POST", "/self-service/login", nil).WithContext(ctx)
	_, err := strat.ProcessIDToken(r, provider, "id-token", clientNonce, f)
	return err
}

func TestProcessIDTokenServerIssuedNonce(t *testing.T) {
	_, reg := pkg.NewFastRegistryWithMocks(t)
	strat := oidc.NewStrategy(reg)
	serverNonce, _, err := flow.IssueIDTokenNonce()
	require.NoError(t, err)

	t.Run("flag on accepts matching nonce and ignores client-submitted nonce", func(t *testing.T) {
		f := loginFlowWithNonce(serverNonce)
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims(serverNonce)}, "client-chosen", f))
	})

	t.Run("flag on rejects missing nonce even for nonce-skipping provider", func(t *testing.T) {
		f := loginFlowWithNonce(serverNonce)
		err := processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims("")}, "", f)
		requireNonceError(t, err, "server-issued nonce is required")
	})

	t.Run("flag on rejects wrong nonce", func(t *testing.T) {
		f := loginFlowWithNonce(serverNonce)
		err := processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims("wrong")}, "wrong", f)
		requireNonceError(t, err, "does not match the server-issued nonce")
	})

	t.Run("flag on does not trust client-submitted nonce matching the token", func(t *testing.T) {
		// Attacker obtains a token minted with their own nonce and submits
		// that nonce alongside it; the flow was issued a different nonce.
		f := loginFlowWithNonce(serverNonce)
		err := processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims("attacker-nonce")}, "attacker-nonce", f)
		requireNonceError(t, err, "does not match the server-issued nonce")
	})

	t.Run("flag on rejects replay into the same flow", func(t *testing.T) {
		nonce, _, err := flow.IssueIDTokenNonce()
		require.NoError(t, err)
		f := loginFlowWithNonce(nonce)
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims(nonce)}, "", f))
		err = processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims(nonce)}, "", f)
		requireNonceError(t, err, "has already been used")
	})

	t.Run("flag on rejects replay into a second flow with a different nonce", func(t *testing.T) {
		nonce, _, err := flow.IssueIDTokenNonce()
		require.NoError(t, err)
		other, _, err := flow.IssueIDTokenNonce()
		require.NoError(t, err)
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims(nonce)}, "", loginFlowWithNonce(nonce)))
		err = processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims(nonce)}, "", loginFlowWithNonce(other))
		requireNonceError(t, err, "does not match the server-issued nonce")
	})

	t.Run("flag on rejects replay into a converted flow carrying the same hash", func(t *testing.T) {
		// Login-to-registration conversion copies the hash; the token was
		// already redeemed on the login flow, so verifying it again
		// against the registration flow must fail as a replay. The
		// conversion itself does not re-verify and completes once.
		nonce, hash, err := flow.IssueIDTokenNonce()
		require.NoError(t, err)
		lf := loginFlowWithNonce(nonce)
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims(nonce)}, "", lf))
		rf := &registration.Flow{Type: flow.TypeAPI, ExpiresAt: time.Now().Add(10 * time.Minute), IDTokenNonceHash: sqlxx.NullString(hash)}
		ctx := contextx.WithConfigValue(t.Context(), config.ViperKeyOIDCServerIssuedIDTokenNonce, true)
		r := httptest.NewRequest("POST", "/self-service/registration", nil).WithContext(ctx)
		_, err = strat.ProcessIDToken(r, &nonceTestProvider{claims: nonceClaims(nonce)}, "id-token", "", rf)
		requireNonceError(t, err, "has already been used")
	})

	t.Run("flag off keeps legacy client nonce behavior", func(t *testing.T) {
		f := loginFlowWithNonce(serverNonce)
		// Client nonce matching the token passes even though the flow hash differs.
		require.NoError(t, processNonceToken(t, strat, false, &nonceTestProvider{claims: nonceClaims("client-nonce")}, "client-nonce", f))
		// Missing token nonce passes for the nonce-skipping provider.
		require.NoError(t, processNonceToken(t, strat, false, &nonceTestProvider{claims: nonceClaims("")}, "", f))
		// Mismatch still fails.
		err := processNonceToken(t, strat, false, &nonceTestProvider{claims: nonceClaims("a")}, "b", f)
		requireNonceError(t, err, "does not match the nonce from the id_token")
		// Token nonce without a submitted nonce still fails.
		err = processNonceToken(t, strat, false, &nonceTestProvider{claims: nonceClaims("a")}, "", f)
		requireNonceError(t, err, "No nonce was provided")
	})

	t.Run("flag on without a flow hash keeps legacy behavior", func(t *testing.T) {
		// Browser flows and flows created before the flag was enabled have
		// no stored hash.
		f := &login.Flow{Type: flow.TypeBrowser, ExpiresAt: time.Now().Add(10 * time.Minute)}
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims("client-nonce")}, "client-nonce", f))
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: nonceClaims("")}, "", f))
	})

	t.Run("used nonce expiry covers token expiry plus leeway", func(t *testing.T) {
		nonce, hash, err := flow.IssueIDTokenNonce()
		require.NoError(t, err)
		f := loginFlowWithNonce(nonce)
		claims := nonceClaims(nonce)
		tokenExp := time.Now().Add(time.Hour).Truncate(time.Second)
		claims.RawClaims = map[string]any{"exp": float64(tokenExp.Unix())}
		require.NoError(t, processNonceToken(t, strat, true, &nonceTestProvider{claims: claims}, "", f))
		var row persistence.UsedNonce
		require.NoError(t, reg.Persister().GetConnection(t.Context()).Where("nonce_hash = ?", hash).First(&row))
		assert.Equal(t, "google", row.ProviderID)
		assert.WithinDuration(t, tokenExp.Add(5*time.Minute), row.ExpiresAt, 2*time.Second)
	})
}

func TestServerIssuedNonceFlowIssuance(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flagOn   bool
		flowType flow.Type
		want     bool
	}{
		{name: "flag on api login", flagOn: true, flowType: flow.TypeAPI, want: true},
		{name: "flag on browser login", flagOn: true, flowType: flow.TypeBrowser, want: false},
		{name: "flag off api login", flagOn: false, flowType: flow.TypeAPI, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, reg := pkg.NewFastRegistryWithMocks(t,
				configx.WithValue(config.ViperKeyOIDCServerIssuedIDTokenNonce, tc.flagOn))
			r := httptest.NewRequest("GET", "/self-service/login/api", nil)
			f, err := login.NewFlow(reg, r, tc.flowType)
			require.NoError(t, err)
			if !tc.want {
				assert.Empty(t, f.IDTokenNonce)
				assert.Empty(t, f.GetIDTokenNonceHash())
				return
			}
			require.NotEmpty(t, f.IDTokenNonce)
			assert.Equal(t, flow.HashIDTokenNonce(f.IDTokenNonce), f.GetIDTokenNonceHash())
			assert.Len(t, f.GetIDTokenNonceHash(), 128)

			// Creation JSON exposes the nonce once, never the hash.
			raw, err := json.Marshal(f)
			require.NoError(t, err)
			assert.Equal(t, f.IDTokenNonce, gjson.GetBytes(raw, "id_token_nonce").String())
			assert.NotContains(t, string(raw), f.GetIDTokenNonceHash())

			// A fetched flow (transient field not persisted) and a submitted
			// flow blob do not leak or accept the nonce again.
			fetched := *f
			fetched.IDTokenNonce = ""
			raw, err = json.Marshal(&fetched)
			require.NoError(t, err)
			assert.False(t, gjson.GetBytes(raw, "id_token_nonce").Exists(), "%s", raw)

			var submitted login.Flow
			require.NoError(t, json.Unmarshal([]byte(`{"id_token_nonce":"forged"}`), &submitted))
			assert.Empty(t, submitted.IDTokenNonce)
		})
	}

	t.Run("flag on api registration", func(t *testing.T) {
		_, reg := pkg.NewFastRegistryWithMocks(t,
			configx.WithValue(config.ViperKeyOIDCServerIssuedIDTokenNonce, true))
		r := httptest.NewRequest("GET", "/self-service/registration/api", nil)
		f, err := registration.NewFlow(reg, r, flow.TypeAPI)
		require.NoError(t, err)
		require.NotEmpty(t, f.IDTokenNonce)
		assert.Equal(t, flow.HashIDTokenNonce(f.IDTokenNonce), f.GetIDTokenNonceHash())
		raw, err := json.Marshal(f)
		require.NoError(t, err)
		assert.Equal(t, f.IDTokenNonce, gjson.GetBytes(raw, "id_token_nonce").String())
		assert.NotContains(t, string(raw), f.GetIDTokenNonceHash())

		var submitted registration.Flow
		require.NoError(t, json.Unmarshal([]byte(`{"id_token_nonce":"forged"}`), &submitted))
		assert.Empty(t, submitted.IDTokenNonce)
	})

	t.Run("flag on browser registration gets no nonce", func(t *testing.T) {
		_, reg := pkg.NewFastRegistryWithMocks(t,
			configx.WithValue(config.ViperKeyOIDCServerIssuedIDTokenNonce, true))
		r := httptest.NewRequest("GET", "/self-service/registration/browser", nil)
		f, err := registration.NewFlow(reg, r, flow.TypeBrowser)
		require.NoError(t, err)
		assert.Empty(t, f.IDTokenNonce)
		assert.Empty(t, f.GetIDTokenNonceHash())
	})
}

// TestServerIssuedNonceLoginToRegistrationConversion drives a native
// login flow submission with a server-issued nonce for an unregistered
// identity: the login flow converts to registration and completes
// exactly once, and replaying the same token into a fresh flow fails.
func TestServerIssuedNonceLoginToRegistrationConversion(t *testing.T) {
	_, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValue(config.ViperKeyOIDCServerIssuedIDTokenNonce, true),
		configx.WithValues(testhelpers.MethodEnableConfig(identity.CredentialsTypeOIDC, true)),
		configx.WithValue(config.ViperKeySelfServiceStrategyConfig+"."+string(identity.CredentialsTypeOIDC)+".config.providers",
			[]map[string]any{{
				"provider":      "test-provider",
				"id":            "test-provider",
				"client_id":     "client",
				"client_secret": "secret",
				"issuer_url":    "https://issuer.example.com/",
				"mapper_url":    "file://./stub/oidc.facebook.jsonnet",
			}}),
		configx.WithValues(testhelpers.DefaultIdentitySchemaConfig("file://stub/registration.schema.json")),
		configx.WithValue(config.ViperKeySelfServiceRegistrationEnabled, true),
	)
	oidc.RegisterTestProvider(t, "test-provider")

	strat := oidc.NewStrategy(reg)
	submit := func(t *testing.T, nonce string) (int, []byte, error) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/self-service/login/api", nil)
		f, _, err := reg.LoginHandler().NewLoginFlow(w, r, flow.TypeAPI)
		require.NoError(t, err)
		require.NotEmpty(t, f.IDTokenNonce, "flag on API flow must carry a server-issued nonce")
		if nonce == "" {
			nonce = f.IDTokenNonce
		}
		token := fmt.Sprintf(`{"iss":"https://issuer.example.com/","sub":"conversion@example.org","email":"conversion@example.org","nonce":%q}`, nonce)
		form := url.Values{
			"method":     {"oidc"},
			"provider":   {"test-provider"},
			"id_token":   {token},
			"csrf_token": {f.CSRFToken},
		}
		req := httptest.NewRequest("POST", "/self-service/login?flow="+f.ID.String(), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		_, err = strat.Login(rec, req, f, nil)
		return rec.Code, rec.Body.Bytes(), err
	}

	code, body, _ := submit(t, "")
	assert.Equal(t, http.StatusOK, code, "%s", body)
	assert.NotEmpty(t, gjson.GetBytes(body, "identity.id").String(), "%s", body)

	// Replay: a fresh flow is issued a different nonce, so a token
	// minted for another flow nonce is rejected and no second identity
	// is created.
	_, _, err := submit(t, "stale-nonce-from-first-flow")
	requireNonceError(t, err, "does not match the server-issued nonce")
	ids, _, err := reg.PrivilegedIdentityPool().ListIdentities(t.Context(), identity.ListIdentityParameters{Expand: identity.ExpandNothing})
	require.NoError(t, err)
	assert.Len(t, ids, 1)
}
