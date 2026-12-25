// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/pkg/errors"

	"github.com/ory/herodot"
)

// Post-quantum ID tokens from generic OpenID Connect providers.
//
// Mirrors Ory Enterprise v26.4.31: a generic provider configured in
// selfservice.methods.oidc may sign ID tokens with ML-DSA-87
// (RFC 9964). Kratos accepts them when the
// provider lists the algorithm in its discovery document's
// id_token_signing_alg_values_supported and publishes the key in
// its JWKS with "kty": "AKP". No configuration change is needed.
//
// The go-oidc verifier used for classical algorithms does not know
// ML-DSA, so ML-DSA tokens are verified here with go-jose. Every
// other algorithm keeps going through go-oidc unchanged.

// Middle tiers ML-DSA-44/65 are never accepted; a provider that cannot
// sign ML-DSA-87 uses the global-standard RS256 fallback path instead.
var mlDSAAlgorithms = []string{"ML-DSA-87"}

// mlDSALeeway bounds clock skew accepted for exp/nbf/iat checks.
const mlDSALeeway = time.Minute

func isMLDSAAlgorithm(alg string) bool {
	return slices.Contains(mlDSAAlgorithms, alg)
}

// idTokenAlgorithm reads alg/kid from the JWS header without
// verifying the token. The values are only used to route and to
// select a key; trust comes from signature verification below.
func idTokenAlgorithm(raw string) (alg, kid string, err error) {
	header, _, found := strings.Cut(raw, ".")
	if !found {
		return "", "", errors.New("id_token is not a compact JWS")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return "", "", errors.Wrap(err, "unable to decode id_token header")
	}
	var h struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if err := json.Unmarshal(decoded, &h); err != nil {
		return "", "", errors.Wrap(err, "unable to decode id_token header")
	}
	return h.Algorithm, h.KeyID, nil
}

type mlDSADiscovery struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

func (g *ProviderGenericOIDC) fetchJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := g.reg.HTTPClient(ctx).HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned status %d", url, resp.StatusCode)
	}
	// Discovery documents and JWKS are small; cap the read so a
	// hostile or broken provider cannot stream unbounded data.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// mlDSAKey fetches the provider JWKS and selects the AKP key for
// kid/alg. Keys that do not parse (unknown kty from a mixed set)
// are skipped instead of failing the whole set.
func (g *ProviderGenericOIDC) mlDSAKey(ctx context.Context, jwksURI, kid, alg string) (*jose.JSONWebKey, error) {
	var rawSet struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := g.fetchJSON(ctx, jwksURI, &rawSet); err != nil {
		return nil, err
	}

	var candidates []*jose.JSONWebKey
	for _, rawKey := range rawSet.Keys {
		var key jose.JSONWebKey
		if err := json.Unmarshal(rawKey, &key); err != nil {
			continue // Mixed JWKS: skip unfamiliar key types.
		}
		if key.Algorithm != alg || (key.Use != "" && key.Use != "sig") || !key.IsPublic() {
			continue
		}
		if kid != "" && key.KeyID != kid {
			continue
		}
		k := key
		candidates = append(candidates, &k)
	}
	if len(candidates) != 1 {
		return nil, fmt.Errorf("expected exactly one %s signing key for kid %q in provider JWKS, found %d", alg, kid, len(candidates))
	}
	return candidates[0], nil
}

func (g *ProviderGenericOIDC) verifyMLDSAIDToken(ctx context.Context, raw, alg, kid string) (*Claims, error) {
	fail := func(err error) (*Claims, error) {
		return nil, errors.WithStack(herodot.ErrBadRequest().WithReasonf("%s", err))
	}

	issuer := strings.TrimSuffix(g.config.IssuerURL, "/")
	var discovery mlDSADiscovery
	if err := g.fetchJSON(ctx, issuer+"/.well-known/openid-configuration", &discovery); err != nil {
		return fail(errors.Wrap(err, "unable to fetch provider discovery document"))
	}
	if strings.TrimSuffix(discovery.Issuer, "/") != issuer {
		return fail(fmt.Errorf("provider discovery issuer %q does not match configured issuer_url %q", discovery.Issuer, g.config.IssuerURL))
	}
	if !slices.Contains(discovery.IDTokenSigningAlgValuesSupported, alg) {
		return fail(fmt.Errorf("provider does not advertise %s in id_token_signing_alg_values_supported", alg))
	}
	if discovery.JWKSURI == "" {
		return fail(errors.New("provider discovery document has no jwks_uri"))
	}

	key, err := g.mlDSAKey(ctx, discovery.JWKSURI, kid, alg)
	if err != nil {
		return fail(err)
	}

	parsed, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	if err != nil {
		return fail(err)
	}
	payload, err := parsed.Verify(key.Key)
	if err != nil {
		return fail(errors.Wrap(err, "unable to verify id_token signature"))
	}

	var registered struct {
		Issuer    string          `json:"iss"`
		Audience  json.RawMessage `json:"aud"`
		ExpiresAt int64           `json:"exp"`
		NotBefore int64           `json:"nbf"`
		IssuedAt  int64           `json:"iat"`
		Azp       string          `json:"azp"`
	}
	if err := json.Unmarshal(payload, &registered); err != nil {
		return fail(err)
	}
	if strings.TrimSuffix(registered.Issuer, "/") != issuer {
		return fail(fmt.Errorf("id_token issuer %q does not match provider issuer %q", registered.Issuer, issuer))
	}

	var audiences []string
	var singleAudience string
	if err := json.Unmarshal(registered.Audience, &singleAudience); err == nil && singleAudience != "" {
		audiences = []string{singleAudience}
	} else if err := json.Unmarshal(registered.Audience, &audiences); err != nil {
		return fail(errors.New("id_token has no valid aud claim"))
	}
	allowedAudiences := append([]string{g.config.ClientID}, g.config.AdditionalIDTokenAudiences...)
	if !slices.ContainsFunc(audiences, func(aud string) bool { return slices.Contains(allowedAudiences, aud) }) {
		return fail(fmt.Errorf("id_token audience %v does not include client_id %q", audiences, g.config.ClientID))
	}
	// OpenID Connect Core 3.1.3.7: with multiple audiences the azp claim
	// MUST be present, and whenever azp is present it must equal the
	// client_id. A multi-audience token without azp could have been
	// minted for another client that shares this provider.
	if len(audiences) > 1 && registered.Azp == "" {
		return fail(errors.New("id_token has multiple audiences but no azp claim"))
	}
	if registered.Azp != "" && registered.Azp != g.config.ClientID {
		return fail(fmt.Errorf("id_token azp %q does not match client_id %q", registered.Azp, g.config.ClientID))
	}

	now := time.Now()
	if registered.ExpiresAt == 0 || now.After(time.Unix(registered.ExpiresAt, 0).Add(mlDSALeeway)) {
		return fail(errors.New("id_token is expired or has no exp claim"))
	}
	if registered.NotBefore != 0 && now.Add(mlDSALeeway).Before(time.Unix(registered.NotBefore, 0)) {
		return fail(errors.New("id_token is not yet valid"))
	}
	if registered.IssuedAt != 0 && now.Add(mlDSALeeway).Before(time.Unix(registered.IssuedAt, 0)) {
		return fail(errors.New("id_token was issued in the future"))
	}

	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return fail(err)
	}
	if claims.Subject == "" {
		return fail(errors.New("id_token has no sub claim"))
	}
	var rawClaims map[string]any
	if err := json.Unmarshal(payload, &rawClaims); err != nil {
		return fail(err)
	}
	claims.RawClaims = rawClaims
	return &claims, nil
}
