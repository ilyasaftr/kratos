// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package passkey_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/strategy/passkey"
	"github.com/ory/kratos/session"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
	"github.com/ory/x/logrusx"
	"github.com/ory/x/sqlxx"
)

// registerES256VirtualCredential registers a fresh ES256 credential for u
// with the virtual authenticator and returns the stored credential plus a
// signing function for assertions. Registration uses authData flags 0x45
// (UP+UV+AT), so the stored credential flags record user verification;
// login AAL must nevertheless come from the assertion flags alone.
func registerES256VirtualCredential(t *testing.T, web *webauthn.WebAuthn, u *virtualUser, credID []byte) (*identity.CredentialWebAuthn, func([]byte) []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	x, y := make([]byte, 32), make([]byte, 32)
	priv.PublicKey.X.FillBytes(x)
	priv.PublicKey.Y.FillBytes(y)
	coseKey, err := cbor.Marshal(map[int64]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	require.NoError(t, err)

	stored, err := virtualRegister(t, web, u, credID, coseKey,
		[]protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256}})
	require.NoError(t, err)
	require.True(t, stored.Flags.UserVerified, "registration flags latch UV on the stored credential")

	return stored, func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
		require.NoError(t, err)
		return sig
	}
}

// TestPasskeyLoginAAL2 drives the real passkey login strategy with a
// virtual authenticator: the session AAL is AAL2 only when the config
// allows it (aal2=if_user_verified) and the assertion itself carries the
// user-verified flag. The stored credential always has UV latched from
// registration, so the non-UV assertion case proves the stored flags are
// not consulted.
func TestPasskeyLoginAAL2(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		aal2     string // empty means leave the config unset
		flags    byte
		expectUV bool
		expect   identity.AuthenticatorAssuranceLevel
	}{
		{name: "UV assertion with if_user_verified is AAL2", aal2: config.PasskeyAAL2IfUserVerified, flags: 0x05, expectUV: true, expect: identity.AuthenticatorAssuranceLevel2},
		{name: "UV assertion with never is AAL1", aal2: config.PasskeyAAL2Never, flags: 0x05, expectUV: true, expect: identity.AuthenticatorAssuranceLevel1},
		{name: "UV assertion with config unset is AAL1", flags: 0x05, expectUV: true, expect: identity.AuthenticatorAssuranceLevel1},
		{name: "non-UV assertion with if_user_verified is AAL1", aal2: config.PasskeyAAL2IfUserVerified, flags: 0x01, expectUV: false, expect: identity.AuthenticatorAssuranceLevel1},
	} {
		t.Run("case="+tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()

			opts := []configx.OptionModifier{
				configx.WithValues(map[string]any{
					config.ViperKeyPasskeyRPDisplayName: "Example",
					config.ViperKeyPasskeyRPID:          "example.com",
					config.ViperKeyPasskeyRPOrigins:     []string{"https://example.com"},
				}),
			}
			if tc.aal2 != "" {
				opts = append(opts, configx.WithValue(config.ViperKeyPasskeyAAL2, tc.aal2))
			}
			fix := newLoginFixture(t, opts...)

			web, err := webauthn.New(fix.conf.PasskeyConfig(ctx))
			require.NoError(t, err)
			u := &virtualUser{}
			credID := []byte("aal2-credential-id")
			stored, sign := registerES256VirtualCredential(t, web, u, credID)

			credConfig, err := json.Marshal(identity.CredentialsWebAuthnConfig{
				Credentials: identity.CredentialsWebAuthn{*stored},
			})
			require.NoError(t, err)
			id := &identity.Identity{
				Traits: identity.Traits(`{"email":"aal2@example.com"}`),
			}
			require.NoError(t, fix.reg.PrivilegedIdentityPool().CreateIdentity(ctx, id))
			id.SetCredentials(identity.CredentialsTypePasskey, identity.Credentials{
				Identifiers: []string{string(u.WebAuthnID())},
				Config:      credConfig,
				Type:        identity.CredentialsTypePasskey,
				Version:     1,
			})
			require.NoError(t, fix.reg.PrivilegedIdentityPool().UpdateIdentity(ctx, id))

			_, sessionData, err := web.BeginDiscoverableLogin()
			require.NoError(t, err)

			f, err := login.NewFlow(fix.reg,
				httptest.NewRequest(http.MethodGet, "http://example.com/self-service/login/api", nil),
				flow.TypeAPI)
			require.NoError(t, err)
			f.InternalContext, err = sjson.SetBytes(f.InternalContext,
				flow.PrefixInternalContextKey(identity.CredentialsTypePasskey, passkey.InternalContextKeySessionData),
				sessionData)
			require.NoError(t, err)
			require.NoError(t, fix.reg.LoginFlowPersister().CreateLoginFlow(ctx, f))

			assertion := virtualAssertionJSON(t, sessionData.Challenge, credID, tc.flags, false, u, sign)
			body, err := json.Marshal(map[string]string{
				"method":        "passkey",
				"passkey_login": string(assertion),
			})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost,
				"http://example.com/self-service/login?flow="+f.ID.String(),
				bytes.NewReader(body)).WithContext(ctx)
			req.Header.Set("Content-Type", "application/json")

			s := passkey.NewStrategy(fix.reg)
			got, err := s.Login(httptest.NewRecorder(), req, f, session.NewInactiveSession())
			require.NoError(t, err)
			require.Equal(t, id.ID, got.ID)

			marker := gjson.GetBytes(f.InternalContext,
				flow.PrefixInternalContextKey(identity.CredentialsTypePasskey, passkey.InternalContextKeyUserVerified))
			if tc.expectUV {
				assert.Equal(t, gjson.True, marker.Type, "UV marker must be the JSON boolean true")
			} else {
				assert.Equal(t, gjson.False, marker.Type, "UV marker must be explicitly the JSON boolean false")
			}

			method := s.CompletedAuthenticationMethodForFlow(ctx, f)
			assert.Equal(t, identity.CredentialsTypePasskey, method.Method)
			assert.Equal(t, tc.expect, method.AAL)

			sess := session.NewInactiveSession()
			sess.CompletedLoginForMethod(method)
			sess.SetAuthenticatorAssuranceLevel()
			assert.Equal(t, tc.expect, sess.AuthenticatorAssuranceLevel,
				"a lone passkey method must carry the session to its AAL")
		})
	}
}

// TestPasskeyCompletedAuthenticationMethodForFlowMarker checks the marker
// handling in isolation: only the JSON boolean true, recorded by a
// validated assertion in this flow, counts as user verification.
func TestPasskeyCompletedAuthenticationMethodForFlowMarker(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	reg := newLoginRegistry(t, configx.WithValue(config.ViperKeyPasskeyAAL2, config.PasskeyAAL2IfUserVerified))
	s := passkey.NewStrategy(reg)

	key := flow.PrefixInternalContextKey(identity.CredentialsTypePasskey, passkey.InternalContextKeyUserVerified)
	for _, tc := range []struct {
		name   string
		marker any
		set    bool
		expect identity.AuthenticatorAssuranceLevel
	}{
		{name: "boolean true", marker: true, set: true, expect: identity.AuthenticatorAssuranceLevel2},
		{name: "boolean false", marker: false, set: true, expect: identity.AuthenticatorAssuranceLevel1},
		{name: "string true does not count", marker: "true", set: true, expect: identity.AuthenticatorAssuranceLevel1},
		{name: "number one does not count", marker: 1, set: true, expect: identity.AuthenticatorAssuranceLevel1},
		{name: "absent marker", set: false, expect: identity.AuthenticatorAssuranceLevel1},
	} {
		t.Run("case="+tc.name, func(t *testing.T) {
			t.Parallel()
			f := &login.Flow{InternalContext: sqlxx.JSONRawMessage(`{}`)}
			if tc.set {
				ic, err := sjson.SetBytes(f.InternalContext, key, tc.marker)
				require.NoError(t, err)
				f.InternalContext = ic
			}
			assert.Equal(t, tc.expect, s.CompletedAuthenticationMethodForFlow(ctx, f).AAL)
		})
	}

	// The flow-independent method stays AAL1: registration, settings and
	// any caller without a validated assertion never get AAL2.
	assert.Equal(t, identity.AuthenticatorAssuranceLevel1, s.CompletedAuthenticationMethod(ctx).AAL)
}

// TestPasskeyCrossOriginCeremony proves the feature flag reaches the
// WebAuthn library: with the flag on (the default) an assertion whose
// clientDataJSON says crossOrigin=true is rejected, and with the flag
// explicitly off the same assertion validates.
func TestPasskeyCrossOriginCeremony(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, tc := range []struct {
		name       string
		flag       *bool // nil leaves the flag unset
		crossLogin bool
		expectErr  bool
	}{
		{name: "flag unset rejects cross-origin assertion", crossLogin: true, expectErr: true},
		{name: "flag unset accepts same-origin assertion", crossLogin: false, expectErr: false},
		{name: "flag on rejects cross-origin assertion", flag: &[]bool{true}[0], crossLogin: true, expectErr: true},
		{name: "flag off accepts cross-origin assertion", flag: &[]bool{false}[0], crossLogin: true, expectErr: false},
	} {
		t.Run("case="+tc.name, func(t *testing.T) {
			t.Parallel()
			opts := []configx.OptionModifier{
				configx.SkipValidation(),
				configx.WithValues(map[string]any{
					config.ViperKeyPasskeyRPDisplayName: "Example",
					config.ViperKeyPasskeyRPID:          "example.com",
					config.ViperKeyPasskeyRPOrigins:     []string{"https://example.com"},
				}),
			}
			if tc.flag != nil {
				opts = append(opts, configx.WithValue(config.ViperKeyFeatureFlagWebAuthnRejectCrossOrigin, *tc.flag))
			}
			conf := config.MustNew(t, logrusx.New("", ""), &contextx.Default{}, opts...)

			web, err := webauthn.New(conf.PasskeyConfig(ctx))
			require.NoError(t, err)
			u := &virtualUser{}
			credID := []byte("cross-origin-credential-id")
			_, sign := registerES256VirtualCredential(t, web, u, credID)

			err = virtualLoginErr(t, web, u, credID, 0x05, tc.crossLogin, sign)
			if tc.expectErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
