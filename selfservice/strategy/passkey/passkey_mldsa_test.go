// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package passkey_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
)

// virtualAuthenticator simulates an authenticator for registration and login
// ceremonies without a browser, for algorithm coverage (ML-DSA, ES256).
type virtualUser struct{ creds []webauthn.Credential }

func (u *virtualUser) WebAuthnID() []byte                         { return []byte("user-handle-1") }
func (u *virtualUser) WebAuthnName() string                       { return "test@example.com" }
func (u *virtualUser) WebAuthnDisplayName() string                { return "Test" }
func (u *virtualUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

var b64url = base64.RawURLEncoding

func virtualClientData(typ string, challenge string) []byte {
	return virtualClientDataCrossOrigin(typ, challenge, false)
}

func virtualClientDataCrossOrigin(typ string, challenge string, crossOrigin bool) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": typ, "challenge": challenge,
		"origin": "https://example.com", "crossOrigin": crossOrigin,
	})
	return b
}

func virtualAuthData(flags byte, credID, coseKey []byte) []byte {
	rpHash := sha256.Sum256([]byte("example.com"))
	var buf bytes.Buffer
	buf.Write(rpHash[:])
	buf.WriteByte(flags)
	_ = binary.Write(&buf, binary.BigEndian, uint32(1))
	if credID != nil {
		buf.Write(make([]byte, 16))
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(credID)))
		buf.Write(credID)
		buf.Write(coseKey)
	}
	return buf.Bytes()
}

func virtualRegister(t *testing.T, web *webauthn.WebAuthn, u *virtualUser, credID, coseKey []byte, offer []protocol.CredentialParameter) (*identity.CredentialWebAuthn, error) {
	t.Helper()
	creation, session, err := web.BeginRegistration(u, webauthn.WithCredentialParameters(offer))
	require.NoError(t, err)
	require.Len(t, creation.Response.Parameters, len(offer))
	for i, p := range creation.Response.Parameters {
		assert.Equal(t, offer[i].Algorithm, p.Algorithm)
	}
	cd := virtualClientData("webauthn.create", session.Challenge)
	attObj, err := cbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{},
		"authData": virtualAuthData(0x45, credID, coseKey),
	})
	require.NoError(t, err)
	resp, _ := json.Marshal(map[string]any{
		"id": b64url.EncodeToString(credID), "rawId": b64url.EncodeToString(credID),
		"type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64url.EncodeToString(cd),
			"attestationObject": b64url.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	})
	parsed, err := protocol.ParseCredentialCreationResponseBytes(resp)
	require.NoError(t, err)
	cred, err := web.CreateCredential(u, *session, parsed)
	if err != nil {
		return nil, err
	}
	u.creds = append(u.creds, *cred)
	return identity.CredentialFromWebAuthn(cred, true, u.WebAuthnID()), nil
}

// virtualAssertionJSON builds a signed assertion response for the given
// challenge. flags is the raw authenticatorData flags byte (0x01 is user
// present only, 0x05 is user present and user verified) and crossOrigin
// is copied into clientDataJSON as a browser would for a cross-origin
// (embedded) ceremony.
func virtualAssertionJSON(t *testing.T, challenge string, credID []byte, flags byte, crossOrigin bool, u *virtualUser, sign func([]byte) []byte) []byte {
	t.Helper()
	cd := virtualClientDataCrossOrigin("webauthn.get", challenge, crossOrigin)
	ad := virtualAuthData(flags, nil, nil)
	cdHash := sha256.Sum256(cd)
	sig := sign(append(append([]byte{}, ad...), cdHash[:]...))
	resp, _ := json.Marshal(map[string]any{
		"id": b64url.EncodeToString(credID), "rawId": b64url.EncodeToString(credID),
		"type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64url.EncodeToString(cd),
			"authenticatorData": b64url.EncodeToString(ad),
			"signature":         b64url.EncodeToString(sig),
			"userHandle":        b64url.EncodeToString(u.WebAuthnID()),
		},
		"clientExtensionResults": map[string]any{},
	})
	return resp
}

func virtualLoginErr(t *testing.T, web *webauthn.WebAuthn, u *virtualUser, credID []byte, flags byte, crossOrigin bool, sign func([]byte) []byte) error {
	t.Helper()
	_, session, err := web.BeginLogin(u)
	require.NoError(t, err)
	resp := virtualAssertionJSON(t, session.Challenge, credID, flags, crossOrigin, u, sign)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(resp)
	if err != nil {
		return err
	}
	_, err = web.ValidateLogin(u, *session, parsed)
	return err
}

func virtualLogin(t *testing.T, web *webauthn.WebAuthn, u *virtualUser, credID []byte, sign func([]byte) []byte) {
	t.Helper()
	require.NoError(t, virtualLoginErr(t, web, u, credID, 0x05, false, sign))
}

func TestPasskeyMLDSAAndFallback(t *testing.T) {
	t.Parallel()
	web, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "Klawu", RPID: "example.com",
		RPOrigins: []string{"https://example.com"},
	})
	require.NoError(t, err)
	offer := make([]protocol.CredentialParameter, len(config.DefaultCredentialParameters))
	for i, a := range config.DefaultCredentialParameters {
		offer[i] = protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: a}
	}
	require.Equal(t, webauthncose.AlgMLDSA87, offer[0].Algorithm)
	require.Equal(t, []webauthncose.COSEAlgorithmIdentifier{webauthncose.AlgMLDSA87, webauthncose.AlgMLDSA65, webauthncose.AlgMLDSA44, webauthncose.AlgES512, webauthncose.AlgES384, webauthncose.AlgEdDSA, webauthncose.AlgES256, webauthncose.AlgRS256}, config.DefaultCredentialParameters)

	t.Run("case=ML-DSA-87 registration and login", func(t *testing.T) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
		require.NoError(t, err)
		coseKey, err := cbor.Marshal(map[int64]any{1: 7, 3: -50, -1: priv.PublicKey().Bytes()})
		require.NoError(t, err)
		u := &virtualUser{}
		stored, err := virtualRegister(t, web, u, []byte("mldsa-credential-id"), coseKey, offer)
		require.NoError(t, err)
		assert.Equal(t, int64(-50), stored.Algorithm)
		assert.Equal(t, []byte("user-handle-1"), stored.UserHandle)
		assert.Equal(t, "Passkey", stored.DisplayName)
		virtualLogin(t, web, u, []byte("mldsa-credential-id"), func(msg []byte) []byte {
			sig, err := priv.Sign(rand.Reader, msg, crypto.Hash(0))
			require.NoError(t, err)
			return sig
		})
	})

	for _, tc := range []struct {
		name   string
		alg    int64
		params mldsa.Parameters
	}{
		{"ML-DSA-65", -49, mldsa.MLDSA65()},
		{"ML-DSA-44", -48, mldsa.MLDSA44()},
	} {
		t.Run("case="+tc.name+" registration and login", func(t *testing.T) {
			priv, err := mldsa.GenerateKey(tc.params)
			require.NoError(t, err)
			coseKey, err := cbor.Marshal(map[int64]any{1: 7, 3: tc.alg, -1: priv.PublicKey().Bytes()})
			require.NoError(t, err)
			u := &virtualUser{}
			credID := []byte(tc.name + "-credential-id")
			stored, err := virtualRegister(t, web, u, credID, coseKey, offer)
			require.NoError(t, err)
			assert.Equal(t, tc.alg, stored.Algorithm)
			virtualLogin(t, web, u, credID, func(msg []byte) []byte {
				sig, err := priv.Sign(rand.Reader, msg, crypto.Hash(0))
				require.NoError(t, err)
				return sig
			})
		})
	}

	for _, tc := range []struct {
		name  string
		alg   int64
		curve elliptic.Curve
		crv   int64
		size  int
		hash  func([]byte) []byte
	}{
		{"ES512", -36, elliptic.P521(), 3, 66, func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }},
		{"ES384", -35, elliptic.P384(), 2, 48, func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }},
	} {
		t.Run("case="+tc.name+" registration and login", func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)
			x, y := make([]byte, tc.size), make([]byte, tc.size)
			priv.X.FillBytes(x)
			priv.Y.FillBytes(y)
			coseKey, err := cbor.Marshal(map[int64]any{1: 2, 3: tc.alg, -1: tc.crv, -2: x, -3: y})
			require.NoError(t, err)
			u := &virtualUser{}
			credID := []byte(tc.name + "-credential-id")
			stored, err := virtualRegister(t, web, u, credID, coseKey, offer)
			require.NoError(t, err)
			assert.Equal(t, tc.alg, stored.Algorithm)
			virtualLogin(t, web, u, credID, func(msg []byte) []byte {
				sig, err := ecdsa.SignASN1(rand.Reader, priv, tc.hash(msg))
				require.NoError(t, err)
				return sig
			})
		})
	}

	t.Run("case=EdDSA registration and login", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		coseKey, err := cbor.Marshal(map[int64]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
		require.NoError(t, err)
		u := &virtualUser{}
		credID := []byte("eddsa-credential-id")
		stored, err := virtualRegister(t, web, u, credID, coseKey, offer)
		require.NoError(t, err)
		assert.Equal(t, int64(-8), stored.Algorithm)
		virtualLogin(t, web, u, credID, func(msg []byte) []byte {
			return ed25519.Sign(priv, msg)
		})
	})

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	x, y := make([]byte, 32), make([]byte, 32)
	ecPriv.PublicKey.X.FillBytes(x)
	ecPriv.PublicKey.Y.FillBytes(y)
	ecCOSE, err := cbor.Marshal(map[int64]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	require.NoError(t, err)

	t.Run("case=ES256 fallback registration and login", func(t *testing.T) {
		u := &virtualUser{}
		stored, err := virtualRegister(t, web, u, []byte("es256-credential-id"), ecCOSE, offer)
		require.NoError(t, err)
		assert.Equal(t, int64(-7), stored.Algorithm)
		assert.Equal(t, []byte("user-handle-1"), stored.UserHandle)
		virtualLogin(t, web, u, []byte("es256-credential-id"), func(msg []byte) []byte {
			h := sha256.Sum256(msg)
			sig, err := ecdsa.SignASN1(rand.Reader, ecPriv, h[:])
			require.NoError(t, err)
			return sig
		})
	})

	t.Run("case=unrequested algorithm rejected", func(t *testing.T) {
		mlOnly := []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA87}}
		u := &virtualUser{}
		_, err := virtualRegister(t, web, u, []byte("es256-unrequested-id"), ecCOSE, mlOnly)
		require.Error(t, err)
	})

	// Stored credentials outside the ladder are rejected at login even
	// though the authenticator could still sign with them: unknown or
	// unoffered identifiers never reach assertion verification.
	// (Rejection test only; no acceptance path.)
	t.Run("case=stored non-ladder credential rejected", func(t *testing.T) {
		for _, alg := range []int64{-37, -258, -259, 0} {
			stored := identity.CredentialWebAuthn{ID: []byte("non-ladder"), Algorithm: alg, IsPasswordless: true}
			assert.False(t, stored.IsAllowedAlgorithm(), "alg %d", alg)
			assert.Empty(t, identity.CredentialsWebAuthn{stored}.ToWebAuthn(), "alg %d", alg)
			assert.Empty(t, identity.CredentialsWebAuthn{stored}.PasswordlessOnly(nil), "alg %d", alg)
		}
		for _, alg := range []int64{-50, -49, -48, -36, -35, -8, -7, -257} {
			stored := identity.CredentialWebAuthn{ID: []byte("allowed"), Algorithm: alg, IsPasswordless: true}
			assert.True(t, stored.IsAllowedAlgorithm(), "alg %d", alg)
			assert.Len(t, identity.CredentialsWebAuthn{stored}.ToWebAuthn(), 1, "alg %d", alg)
		}
	})
}
