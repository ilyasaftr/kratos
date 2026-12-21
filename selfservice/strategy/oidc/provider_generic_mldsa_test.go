// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oidc_test

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/selfservice/strategy/oidc"
	"github.com/ory/x/configx"
)

// mlDSAIssuer is a minimal generic OIDC provider that signs ID
// tokens with ML-DSA-44 and publishes a mixed JWKS (an unknown key
// type next to the AKP key), like a provider mid-rotation.
type mlDSAIssuer struct {
	server     *httptest.Server
	privateKey *mldsa.PrivateKey
	advertised []string
}

func newMLDSAIssuer(t *testing.T) *mlDSAIssuer {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	issuer := &mlDSAIssuer{privateKey: priv, advertised: []string{"ML-DSA-44"}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer.server.URL,
			"jwks_uri":                              issuer.server.URL + "/jwks.json",
			"id_token_signing_alg_values_supported": issuer.advertised,
			"authorization_endpoint":                issuer.server.URL + "/auth",
			"token_endpoint":                        issuer.server.URL + "/token",
			"userinfo_endpoint":                     issuer.server.URL + "/userinfo",
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: priv.PublicKey(), KeyID: "mldsa44-1", Algorithm: "ML-DSA-44", Use: "sig"},
		}}
		raw, err := json.Marshal(set)
		require.NoError(t, err)
		var decoded map[string]any
		require.NoError(t, json.Unmarshal(raw, &decoded))
		// An unfamiliar key type in the same set must be skipped,
		// not fail verification of the keys that are understood.
		decoded["keys"] = append([]any{
			map[string]any{"kty": "UNKNOWN-FUTURE", "kid": "future-1", "alg": "ML-DSA-44", "use": "sig"},
		}, decoded["keys"].([]any)...)
		_ = json.NewEncoder(w).Encode(decoded)
	})
	issuer.server = httptest.NewServer(mux)
	t.Cleanup(issuer.server.Close)
	return issuer
}

func (i *mlDSAIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = i.server.URL
	}
	if _, ok := claims["aud"]; !ok {
		claims["aud"] = "client"
	}
	if _, ok := claims["sub"]; !ok {
		claims["sub"] = "subject-1"
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = time.Now().Add(time.Hour).Unix()
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = time.Now().Unix()
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA44, Key: i.privateKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "mldsa44-1"),
	)
	require.NoError(t, err)
	signed, err := signer.Sign(payload)
	require.NoError(t, err)
	raw, err := signed.CompactSerialize()
	require.NoError(t, err)
	return raw
}

func TestProviderGenericOIDC_MLDSAIDToken(t *testing.T) {
	_, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValue(config.ViperKeyPublicBaseURL, "https://ory.sh"))

	claimsFor := func(t *testing.T, issuer *mlDSAIssuer, raw string) (*oidc.Claims, error) {
		p := oidc.NewProviderGenericOIDC(&oidc.Configuration{
			Provider:     "generic",
			ID:           "mldsa",
			ClientID:     "client",
			ClientSecret: "secret",
			IssuerURL:    issuer.server.URL,
			Mapper:       "file://./stub/hydra.schema.json",
		}, reg)
		exchange := (&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw})
		return p.(oidc.OAuth2Provider).Claims(t.Context(), exchange, nil)
	}

	t.Run("case=accepts ML-DSA-44 ID token from advertised provider", func(t *testing.T) {
		issuer := newMLDSAIssuer(t)
		claims, err := claimsFor(t, issuer, issuer.sign(t, map[string]any{
			"email": "user@example.org", "email_verified": true, "nonce": "nonce-1",
		}))
		require.NoError(t, err)
		assert.Equal(t, "subject-1", claims.Subject)
		assert.Equal(t, "user@example.org", claims.Email)
		assert.Equal(t, "nonce-1", claims.Nonce)
		assert.Equal(t, issuer.server.URL, claims.Issuer)
	})

	t.Run("case=rejects ML-DSA-44 when provider does not advertise it", func(t *testing.T) {
		issuer := newMLDSAIssuer(t)
		issuer.advertised = []string{"RS256"}
		_, err := claimsFor(t, issuer, issuer.sign(t, map[string]any{}))
		require.Error(t, err)
	})

	t.Run("case=rejects wrong audience", func(t *testing.T) {
		issuer := newMLDSAIssuer(t)
		_, err := claimsFor(t, issuer, issuer.sign(t, map[string]any{"aud": "someone-else"}))
		require.Error(t, err)
	})

	t.Run("case=rejects expired token", func(t *testing.T) {
		issuer := newMLDSAIssuer(t)
		_, err := claimsFor(t, issuer, issuer.sign(t, map[string]any{
			"exp": time.Now().Add(-time.Hour).Unix(),
		}))
		require.Error(t, err)
	})

	t.Run("case=rejects token signed by another key", func(t *testing.T) {
		issuer := newMLDSAIssuer(t)
		other := newMLDSAIssuer(t)
		raw := other.sign(t, map[string]any{"iss": issuer.server.URL})
		_, err := claimsFor(t, issuer, raw)
		require.Error(t, err)
	})
}
