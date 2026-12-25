// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
)

func TestCredentialConversion(t *testing.T) {
	expected := &webauthn.Credential{
		ID:              []byte("abcdef"),
		PublicKey:       []byte("foobar"),
		AttestationType: "test",
		Transport:       []protocol.AuthenticatorTransport{protocol.Internal, protocol.Hybrid},
		Authenticator: webauthn.Authenticator{
			AAGUID:       []byte("baz"),
			SignCount:    1,
			CloneWarning: false,
		},
	}

	userHandle := []byte("user-handle-1")
	actual := CredentialFromWebAuthn(expected, false, userHandle).ToWebAuthn()
	assert.Equal(t, expected, actual)

	// Stored credentials carry their COSE algorithm; ES256 (-7) is an
	// allowed fallback, so the AAL filters below see the credential.
	stored := func(passwordless bool) CredentialWebAuthn {
		c := *CredentialFromWebAuthn(expected, passwordless, userHandle)
		c.Algorithm = -7
		return c
	}
	actualList := CredentialsWebAuthn{stored(false)}.ToWebAuthnFiltered(AuthenticatorAssuranceLevel2, nil)
	assert.Equal(t, []webauthn.Credential{*expected}, actualList)

	actualList = CredentialsWebAuthn{stored(true)}.ToWebAuthnFiltered(AuthenticatorAssuranceLevel1, nil)
	assert.Equal(t, []webauthn.Credential{*expected}, actualList)

	actualList = CredentialsWebAuthn{stored(true)}.ToWebAuthnFiltered(AuthenticatorAssuranceLevel2, nil)
	assert.Len(t, actualList, 0)

	actualList = CredentialsWebAuthn{stored(false)}.ToWebAuthnFiltered(AuthenticatorAssuranceLevel1, nil)
	assert.Len(t, actualList, 0)

	fromWebAuthn := CredentialFromWebAuthn(expected, true, userHandle)
	assert.True(t, fromWebAuthn.IsPasswordless)
	fromWebAuthn = CredentialFromWebAuthn(expected, false, userHandle)
	assert.False(t, fromWebAuthn.IsPasswordless)

	expected.Authenticator.AAGUID = uuid.Must(uuid.FromString("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4")).Bytes()
	fromWebAuthn = CredentialFromWebAuthn(expected, false, userHandle)
	assert.Equal(t, "Google Password Manager", fromWebAuthn.DisplayName)
}

func TestUpdateFromLogin(t *testing.T) {
	t.Parallel()

	// newCreds builds a single stored credential with the given starting sign count.
	newCreds := func(signCount uint32) CredentialsWebAuthn {
		return CredentialsWebAuthn{{
			ID:            []byte("cred-1"),
			Authenticator: &AuthenticatorWebAuthn{SignCount: signCount},
		}}
	}

	// validated mimics the *webauthn.Credential returned by the library: it has
	// the matching ID and the post-assertion authenticator state.
	validated := func(id []byte, signCount uint32, cloneWarning bool) *webauthn.Credential {
		return &webauthn.Credential{
			ID: id,
			Authenticator: webauthn.Authenticator{
				SignCount:    signCount,
				CloneWarning: cloneWarning,
			},
		}
	}

	t.Run("case=advances the stored sign count", func(t *testing.T) {
		c := newCreds(3)
		assert.True(t, c.UpdateFromLogin(validated([]byte("cred-1"), 10, false)))
		assert.EqualValues(t, 10, c[0].Authenticator.SignCount)
		assert.False(t, c[0].Authenticator.CloneWarning)
	})

	t.Run("case=flags a clone when the counter did not advance", func(t *testing.T) {
		// go-webauthn keeps SignCount unchanged and sets CloneWarning when the
		// counter regresses or stalls (on a non-zero counter). The clone warning
		// is newly set, so the config must be persisted.
		c := newCreds(10)
		assert.True(t, c.UpdateFromLogin(validated([]byte("cred-1"), 10, true)))
		assert.True(t, c[0].Authenticator.CloneWarning)
		assert.EqualValues(t, 10, c[0].Authenticator.SignCount)
	})

	t.Run("case=does not lower a regressing sign count", func(t *testing.T) {
		// The library never returns a lower counter (it flags a clone and leaves
		// the count unchanged), but UpdateFromLogin must never decrement the
		// stored counter, which would weaken clone detection.
		c := newCreds(10)
		assert.False(t, c.UpdateFromLogin(validated([]byte("cred-1"), 5, false)))
		assert.EqualValues(t, 10, c[0].Authenticator.SignCount)
	})

	t.Run("case=synced passkey reporting a static zero counter is a no-op", func(t *testing.T) {
		// Synced passkeys (Apple/Google) always report 0; go-webauthn leaves the
		// counter at 0 and never raises a clone warning, so nothing changes.
		c := newCreds(0)
		assert.False(t, c.UpdateFromLogin(validated([]byte("cred-1"), 0, false)))
		assert.EqualValues(t, 0, c[0].Authenticator.SignCount)
	})

	t.Run("case=no matching credential is a no-op", func(t *testing.T) {
		c := newCreds(3)
		assert.False(t, c.UpdateFromLogin(validated([]byte("other"), 99, false)))
		assert.EqualValues(t, 3, c[0].Authenticator.SignCount)
	})

	t.Run("case=nil validated credential is a no-op", func(t *testing.T) {
		c := newCreds(3)
		assert.False(t, c.UpdateFromLogin(nil))
		assert.EqualValues(t, 3, c[0].Authenticator.SignCount)
	})

	t.Run("case=initialises a missing authenticator before updating", func(t *testing.T) {
		c := CredentialsWebAuthn{{ID: []byte("cred-1")}}
		assert.True(t, c.UpdateFromLogin(validated([]byte("cred-1"), 5, false)))
		require.NotNil(t, c[0].Authenticator)
		assert.EqualValues(t, 5, c[0].Authenticator.SignCount)
	})

	t.Run("case=advancing counter clears a sticky clone warning", func(t *testing.T) {
		// Regression: a regressed counter sets CloneWarning, then later
		// assertions with an advancing counter never cleared it because
		// go-webauthn copies the stored warning onto the validated
		// credential. UpdateFromLogin must clear it on advance.
		c := newCreds(10)
		assert.True(t, c.UpdateFromLogin(validated([]byte("cred-1"), 10, true)))
		assert.True(t, c[0].Authenticator.CloneWarning)

		assert.True(t, c.UpdateFromLogin(validated([]byte("cred-1"), 11, true)))
		assert.False(t, c[0].Authenticator.CloneWarning)
		assert.EqualValues(t, 11, c[0].Authenticator.SignCount)
	})

	t.Run("case=non-advancing counter keeps the clone warning", func(t *testing.T) {
		c := newCreds(10)
		c[0].Authenticator.CloneWarning = true
		assert.False(t, c.UpdateFromLogin(validated([]byte("cred-1"), 10, true)))
		assert.True(t, c[0].Authenticator.CloneWarning)
	})

	// withBackup builds a stored credential that carries backup flags.
	withBackup := func(signCount uint32, backupState bool) CredentialsWebAuthn {
		return CredentialsWebAuthn{{
			ID:            []byte("cred-1"),
			Authenticator: &AuthenticatorWebAuthn{SignCount: signCount},
			Flags:         &CredentialWebAuthnFlags{BackupEligible: true, BackupState: backupState},
		}}
	}

	// validatedWithBackup is like validated but also reports the post-assertion
	// backup flags the library copies from the authenticator data.
	validatedWithBackup := func(id []byte, signCount uint32, backupState bool) *webauthn.Credential {
		v := validated(id, signCount, false)
		v.Flags = webauthn.CredentialFlags{BackupEligible: true, BackupState: backupState}
		return v
	}

	t.Run("case=refreshes backup state when the credential gets synced", func(t *testing.T) {
		// A passkey registered device-bound (BS=false) and later synced to
		// iCloud/Google reports BS=true on the next login.
		c := withBackup(3, false)
		assert.True(t, c.UpdateFromLogin(validatedWithBackup([]byte("cred-1"), 4, true)))
		assert.True(t, c[0].Flags.BackupState)
	})

	t.Run("case=a backup state change alone triggers a persist", func(t *testing.T) {
		// The counter is unchanged, but the credential stopped being synced, so
		// the flipped backup state must still be written back.
		c := withBackup(3, true)
		assert.True(t, c.UpdateFromLogin(validatedWithBackup([]byte("cred-1"), 3, false)))
		assert.False(t, c[0].Flags.BackupState)
	})

	t.Run("case=an unchanged backup state is a no-op", func(t *testing.T) {
		c := withBackup(3, true)
		assert.False(t, c.UpdateFromLogin(validatedWithBackup([]byte("cred-1"), 3, true)))
		assert.True(t, c[0].Flags.BackupState)
	})
}

func TestPasswordlessOnly(t *testing.T) {
	a := *CredentialFromWebAuthn(&webauthn.Credential{ID: []byte("a"), Attestation: webauthn.CredentialAttestation{PublicKeyAlgorithm: -7}}, false, []byte("handle-a"))
	b := *CredentialFromWebAuthn(&webauthn.Credential{ID: []byte("b"), Attestation: webauthn.CredentialAttestation{PublicKeyAlgorithm: -7}}, false, []byte("handle-b"))
	c := *CredentialFromWebAuthn(&webauthn.Credential{ID: []byte("c"), Attestation: webauthn.CredentialAttestation{PublicKeyAlgorithm: -7}}, true, []byte("handle-c"))
	d := *CredentialFromWebAuthn(&webauthn.Credential{ID: []byte("d"), Attestation: webauthn.CredentialAttestation{PublicKeyAlgorithm: -7}}, false, []byte("handle-d"))
	e := *CredentialFromWebAuthn(&webauthn.Credential{ID: []byte("e"), Attestation: webauthn.CredentialAttestation{PublicKeyAlgorithm: -7}}, true, []byte("handle-e"))
	expected := CredentialsWebAuthn{a, b, c, d, e}

	actual := expected.PasswordlessOnly(nil)
	require.Len(t, actual, 2)
	assert.Equal(t, []webauthn.Credential{*c.ToWebAuthn(), *e.ToWebAuthn()}, actual)
}

func TestCredentialFromWebAuthnRecordsAlgorithm(t *testing.T) {
	t.Parallel()

	// Algorithm from attestation metadata, unknown AAGUID falls back to a
	// generic display name instead of blank.
	cred := CredentialFromWebAuthn(&webauthn.Credential{
		ID:          []byte("mldsa-cred"),
		Attestation: webauthn.CredentialAttestation{PublicKeyAlgorithm: -50},
		Authenticator: webauthn.Authenticator{
			AAGUID: uuid.Must(uuid.FromString("00000000-0000-0000-0000-000000000001")).Bytes(),
		},
	}, true, []byte("handle-mldsa"))
	assert.Equal(t, int64(-50), cred.Algorithm)
	assert.Equal(t, "Passkey", cred.DisplayName)

	// Algorithm parsed from the COSE public key when attestation metadata
	// does not carry it: {1: 7 (AKP), 3: -50 (ML-DSA-87), -1: h'01'}.
	cred = CredentialFromWebAuthn(&webauthn.Credential{
		ID:        []byte("mldsa-cred-2"),
		PublicKey: []byte{0xa3, 0x01, 0x07, 0x03, 0x38, 0x31, 0x20, 0x41, 0x01},
	}, true, []byte("handle-mldsa-2"))
	assert.Equal(t, int64(-50), cred.Algorithm)
}

func TestCredentialFromWebAuthnRecordsUserHandle(t *testing.T) {
	t.Parallel()

	handle := []byte("ceremony-user-handle")
	cred := CredentialFromWebAuthn(&webauthn.Credential{ID: []byte("cred-1")}, true, handle)
	assert.Equal(t, []byte("ceremony-user-handle"), cred.UserHandle)

	// The stored handle is a clone: mutating the ceremony's slice afterwards
	// must not rewrite the credential's binding.
	handle[0] = 'X'
	assert.Equal(t, []byte("ceremony-user-handle"), cred.UserHandle)
}

func TestCredentialsWebAuthnConfigUserHandleJSON(t *testing.T) {
	t.Parallel()

	config := CredentialsWebAuthnConfig{Credentials: CredentialsWebAuthn{
		{ID: []byte("cred-1"), PublicKey: []byte("pk-1"), UserHandle: []byte("handle-1")},
		{ID: []byte("cred-2"), PublicKey: []byte("pk-2"), UserHandle: []byte("handle-2")},
	}}

	encoded, err := json.Marshal(config)
	require.NoError(t, err)

	// The handle lives on each credential, never on the config.
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &raw))
	assert.NotContains(t, raw, "user_handle")
	assert.Contains(t, string(encoded), `"user_handle":"`+base64.StdEncoding.EncodeToString([]byte("handle-1"))+`"`)
	assert.Contains(t, string(encoded), `"user_handle":"`+base64.StdEncoding.EncodeToString([]byte("handle-2"))+`"`)

	var decoded CredentialsWebAuthnConfig
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, config, decoded)
}

func TestValidateWebAuthnUserHandle(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		handle  []byte
		wantErr bool
	}{
		{name: "nil handle", handle: nil, wantErr: true},
		{name: "empty handle", handle: []byte{}, wantErr: true},
		{name: "one byte handle", handle: []byte("a")},
		{name: "64 byte handle", handle: make([]byte, 64)},
		{name: "65 byte handle", handle: make([]byte, 65), wantErr: true},
	} {
		t.Run("case="+tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateWebAuthnUserHandle(tc.handle)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tc.wantErr, (&CredentialWebAuthn{UserHandle: tc.handle}).ValidateUserHandle() != nil)
		})
	}

	t.Run("case=config validation rejects any credential without a valid handle", func(t *testing.T) {
		t.Parallel()
		valid := &CredentialsWebAuthnConfig{Credentials: CredentialsWebAuthn{
			{ID: []byte("cred-1"), UserHandle: []byte("handle-1")},
			{ID: []byte("cred-2"), UserHandle: []byte("handle-2")},
		}}
		assert.NoError(t, valid.ValidateUserHandles())

		invalid := &CredentialsWebAuthnConfig{Credentials: CredentialsWebAuthn{
			{ID: []byte("cred-1"), UserHandle: []byte("handle-1")},
			{ID: []byte("cred-2")},
		}}
		assert.Error(t, invalid.ValidateUserHandles())
		_, err := invalid.UserHandleIdentifiers()
		assert.Error(t, err)
	})

	t.Run("case=identifiers are the deduplicated sorted credential handles", func(t *testing.T) {
		t.Parallel()
		config := &CredentialsWebAuthnConfig{Credentials: CredentialsWebAuthn{
			{ID: []byte("cred-1"), UserHandle: []byte("handle-b")},
			{ID: []byte("cred-2"), UserHandle: []byte("handle-a")},
			{ID: []byte("cred-3"), UserHandle: []byte("handle-b")},
		}}
		identifiers, err := config.UserHandleIdentifiers()
		require.NoError(t, err)
		assert.Equal(t, []string{"handle-a", "handle-b"}, identifiers)
	})
}

func TestNewWebAuthnUserHandle(t *testing.T) {
	t.Parallel()

	seen := make(map[string]struct{}, 64)
	for range 64 {
		handle := NewWebAuthnUserHandle()
		assert.Len(t, handle, 43)
		decoded, err := base64.RawURLEncoding.DecodeString(string(handle))
		require.NoError(t, err, "handle must be unpadded base64url: %q", handle)
		assert.Len(t, decoded, 32)
		assert.NoError(t, ValidateWebAuthnUserHandle(handle))
		_, duplicate := seen[string(handle)]
		assert.False(t, duplicate, "generated handles must be unique: %q", handle)
		seen[string(handle)] = struct{}{}
	}
}

func TestCredentialCaps(t *testing.T) {
	t.Parallel()

	t.Run("case=synthetic ML-DSA-87 credential fits the stored size cap", func(t *testing.T) {
		t.Parallel()
		// ML-DSA-87 public keys are 2592 bytes; the stored COSE key is
		// that plus a few CBOR framing bytes, base64-expanded in JSON.
		cred := CredentialWebAuthn{
			ID:              make([]byte, 32),
			PublicKey:       make([]byte, 2592),
			UserHandle:      []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"),
			AttestationType: "none",
			Authenticator:   &AuthenticatorWebAuthn{AAGUID: make([]byte, 16)},
			DisplayName:     "Passkey",
			Algorithm:       -50, // ML-DSA-87
			IsPasswordless:  true,
			Flags:           &CredentialWebAuthnFlags{UserPresent: true, UserVerified: true, BackupEligible: true, BackupState: true},
			Transport:       []protocol.AuthenticatorTransport{protocol.Internal, protocol.Hybrid},
		}
		encoded, err := json.Marshal(cred)
		require.NoError(t, err)
		assert.Less(t, len(encoded), MaxStoredCredentialJSONBytes,
			"stored ML-DSA-87 credential must fit the 16 KiB cap, got %d bytes", len(encoded))
		assert.Less(t, len(encoded), 5*1024, "expected roughly 3.9 KiB, got %d bytes", len(encoded))
		require.NoError(t, cred.ValidateCaps())
	})

	t.Run("case=display name cap counts runes", func(t *testing.T) {
		t.Parallel()
		// 128 multibyte runes fit, 129 do not.
		require.NoError(t, ValidateCredentialDisplayName(strings.Repeat("é", MaxCredentialDisplayNameRunes)))
		require.Error(t, ValidateCredentialDisplayName(strings.Repeat("é", MaxCredentialDisplayNameRunes+1)))
		require.Error(t, ValidateCredentialDisplayName(strings.Repeat("a", MaxCredentialDisplayNameRunes+1)))
	})

	t.Run("case=oversize stored credential is rejected", func(t *testing.T) {
		t.Parallel()
		cred := CredentialWebAuthn{
			ID:         []byte("cred"),
			PublicKey:  make([]byte, MaxStoredCredentialJSONBytes),
			UserHandle: []byte("handle"),
			// Attestation-bearing imports are the realistic oversize case.
			Attestation: &CredentialWebAuthnAttestation{Object: make([]byte, MaxStoredCredentialJSONBytes)},
		}
		require.Error(t, cred.ValidateStoredSize())
		require.Error(t, cred.ValidateCaps())
	})

	t.Run("case=config count cap", func(t *testing.T) {
		t.Parallel()
		creds := make(CredentialsWebAuthn, MaxWebAuthnCredentialsPerType)
		for i := range creds {
			creds[i] = CredentialWebAuthn{ID: []byte{byte(i)}, UserHandle: []byte("handle")}
		}
		require.NoError(t, (&CredentialsWebAuthnConfig{Credentials: creds}).ValidateCredentialCaps())
		creds = append(creds, CredentialWebAuthn{ID: []byte("one-too-many"), UserHandle: []byte("handle")})
		require.Error(t, (&CredentialsWebAuthnConfig{Credentials: creds}).ValidateCredentialCaps())
	})
}
