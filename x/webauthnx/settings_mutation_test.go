// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package webauthnx_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/x/webauthnx"
)

func configWith(t *testing.T, creds ...identity.CredentialWebAuthn) []byte {
	t.Helper()
	encoded, err := json.Marshal(identity.CredentialsWebAuthnConfig{
		Credentials: creds,
	})
	require.NoError(t, err)
	return encoded
}

func decode(t *testing.T, encoded []byte) identity.CredentialsWebAuthnConfig {
	t.Helper()
	var cc identity.CredentialsWebAuthnConfig
	require.NoError(t, json.Unmarshal(encoded, &cc))
	return cc
}

func TestAddCredentialMutation(t *testing.T) {
	t.Parallel()

	credA := identity.CredentialWebAuthn{ID: []byte("cred-a"), UserHandle: []byte("handle-a"), IsPasswordless: true}
	credB := identity.CredentialWebAuthn{ID: []byte("cred-b"), UserHandle: []byte("handle-b"), IsPasswordless: true}

	t.Run("case=adds to an empty config on first enrollment", func(t *testing.T) {
		t.Parallel()
		out, err := webauthnx.AddCredentialMutation(credA, "#/register")([]byte("{}"))
		require.NoError(t, err)
		cc := decode(t, out)
		require.Len(t, cc.Credentials, 1)
		assert.Equal(t, credA.ID, cc.Credentials[0].ID)
		assert.Equal(t, []byte("handle-a"), cc.Credentials[0].UserHandle)
		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(out, &raw))
		assert.NotContains(t, raw, "user_handle", "the handle must not be stored at config level")
	})

	t.Run("case=appends without losing existing credentials", func(t *testing.T) {
		t.Parallel()
		out, err := webauthnx.AddCredentialMutation(credB, "#/register")(configWith(t, credA))
		require.NoError(t, err)
		cc := decode(t, out)
		require.Len(t, cc.Credentials, 2)
		assert.Equal(t, credA.ID, cc.Credentials[0].ID)
		assert.Equal(t, credB.ID, cc.Credentials[1].ID)
		// Adding a second credential must preserve the first credential's
		// handle byte-for-byte and bind the new credential to its own handle.
		assert.Equal(t, []byte("handle-a"), cc.Credentials[0].UserHandle)
		assert.Equal(t, []byte("handle-b"), cc.Credentials[1].UserHandle)
	})

	t.Run("case=rejects a credential that is already registered", func(t *testing.T) {
		t.Parallel()
		_, err := webauthnx.AddCredentialMutation(credA, "#/register")(configWith(t, credA, credB))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "already registered")
	})

	for _, tc := range []struct {
		name   string
		handle []byte
	}{
		{name: "missing user handle", handle: nil},
		{name: "empty user handle", handle: []byte{}},
		{name: "oversized user handle", handle: make([]byte, 65)},
	} {
		t.Run("case=rejects a credential with "+tc.name, func(t *testing.T) {
			t.Parallel()
			invalid := identity.CredentialWebAuthn{ID: []byte("cred-invalid"), UserHandle: tc.handle, IsPasswordless: true}
			out, err := webauthnx.AddCredentialMutation(invalid, "#/register")(configWith(t, credA))
			require.Error(t, err)
			assert.Nil(t, out, "a credential without a valid handle must never be persisted")
			var herr *herodot.DefaultError
			require.True(t, errors.As(err, &herr), "expected a *herodot.DefaultError, got %T: %v", err, err)
			assert.Contains(t, herr.Reason(), "user handle")
		})
	}
}

func TestRemoveCredentialMutation(t *testing.T) {
	t.Parallel()

	passkeyA := identity.CredentialWebAuthn{ID: []byte("cred-a"), UserHandle: []byte("handle-a"), IsPasswordless: true}
	passkeyB := identity.CredentialWebAuthn{ID: []byte("cred-b"), UserHandle: []byte("handle-b"), IsPasswordless: true}
	mfaKey := identity.CredentialWebAuthn{ID: []byte("cred-mfa"), UserHandle: []byte("handle-mfa"), IsPasswordless: false}
	remove := func(id []byte, other int, passwordlessOnly bool) func([]byte) ([]byte, error) {
		return webauthnx.RemoveCredentialMutation(fmt.Sprintf("%x", id), other, passwordlessOnly, "not set up", "does not exist")
	}

	t.Run("case=removes one of two passkeys", func(t *testing.T) {
		t.Parallel()
		out, err := remove(passkeyA.ID, 0, false)(configWith(t, passkeyA, passkeyB))
		require.NoError(t, err)
		cc := decode(t, out)
		require.Len(t, cc.Credentials, 1)
		assert.Equal(t, passkeyB.ID, cc.Credentials[0].ID)
		// Removing one credential leaves the other's handle untouched.
		assert.Equal(t, []byte("handle-b"), cc.Credentials[0].UserHandle)
	})

	t.Run("case=removing the last passkey deletes the config when another factor remains", func(t *testing.T) {
		t.Parallel()
		out, err := remove(passkeyA.ID, 1, false)(configWith(t, passkeyA))
		require.NoError(t, err)
		assert.Nil(t, out, "a nil config deletes the credential row")
	})

	t.Run("case=refuses to remove the last first-factor passkey", func(t *testing.T) {
		t.Parallel()
		_, err := remove(passkeyA.ID, 0, false)(configWith(t, passkeyA))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "lock you out")
	})

	t.Run("case=second concurrent removal observes the lockout", func(t *testing.T) {
		t.Parallel()
		// First removal of two passkeys succeeds; applying the second
		// removal to its result must be rejected, not lose the update.
		afterFirst, err := remove(passkeyA.ID, 0, false)(configWith(t, passkeyA, passkeyB))
		require.NoError(t, err)
		_, err = remove(passkeyB.ID, 0, false)(afterFirst)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "lock you out")
	})

	t.Run("case=webauthn MFA key can always be removed", func(t *testing.T) {
		t.Parallel()
		out, err := remove(mfaKey.ID, 0, true)(configWith(t, mfaKey))
		require.NoError(t, err)
		assert.Nil(t, out)
	})

	t.Run("case=webauthn passwordless key counts only passwordless credentials", func(t *testing.T) {
		t.Parallel()
		// An MFA key does not keep the user able to sign in, so removing
		// the only passwordless key is refused even though a credential
		// would remain.
		_, err := remove(passkeyA.ID, 0, true)(configWith(t, passkeyA, mfaKey))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "lock you out")

		out, err := remove(passkeyA.ID, 1, true)(configWith(t, passkeyA, mfaKey))
		require.NoError(t, err)
		assert.Len(t, decode(t, out).Credentials, 1)
	})

	t.Run("case=unknown credential and empty config are bad requests", func(t *testing.T) {
		t.Parallel()
		requireBadRequest := func(err error, reason string) {
			t.Helper()
			require.Error(t, err)
			var herr *herodot.DefaultError
			require.True(t, errors.As(err, &herr), "expected a *herodot.DefaultError, got %T: %v", err, err)
			assert.Equal(t, herodot.ErrBadRequest().StatusCode(), herr.StatusCode())
			assert.Contains(t, herr.Reason(), reason)
		}

		_, err := remove([]byte("nope"), 1, false)(configWith(t, passkeyA))
		requireBadRequest(err, "does not exist")

		_, err = remove(passkeyA.ID, 1, false)([]byte("{}"))
		requireBadRequest(err, "not set up")
	})
}

func TestAddCredentialMutationCaps(t *testing.T) {
	t.Parallel()

	many := func(n int) []identity.CredentialWebAuthn {
		creds := make([]identity.CredentialWebAuthn, n)
		for i := range creds {
			creds[i] = identity.CredentialWebAuthn{
				ID:         []byte(fmt.Sprintf("cred-%d", i)),
				UserHandle: []byte(fmt.Sprintf("handle-%d", i)),
			}
		}
		return creds
	}
	newCred := identity.CredentialWebAuthn{ID: []byte("cred-new"), UserHandle: []byte("handle-new")}

	t.Run("case=32nd credential is accepted", func(t *testing.T) {
		t.Parallel()
		out, err := webauthnx.AddCredentialMutation(newCred, "#/register")(configWith(t, many(identity.MaxWebAuthnCredentialsPerType-1)...))
		require.NoError(t, err)
		assert.Len(t, decode(t, out).Credentials, identity.MaxWebAuthnCredentialsPerType)
	})

	t.Run("case=33rd credential is rejected inside the lock", func(t *testing.T) {
		t.Parallel()
		out, err := webauthnx.AddCredentialMutation(newCred, "#/register")(configWith(t, many(identity.MaxWebAuthnCredentialsPerType)...))
		require.Error(t, err)
		assert.Nil(t, out)
		assert.Contains(t, err.Error(), "maximum number")
	})

	t.Run("case=display name over 128 runes is rejected", func(t *testing.T) {
		t.Parallel()
		cred := newCred
		cred.DisplayName = strings.Repeat("é", identity.MaxCredentialDisplayNameRunes+1)
		out, err := webauthnx.AddCredentialMutation(cred, "#/register")([]byte("{}"))
		require.Error(t, err)
		assert.Nil(t, out)
		assert.Contains(t, err.Error(), "display name")

		cred.DisplayName = strings.Repeat("é", identity.MaxCredentialDisplayNameRunes)
		out, err = webauthnx.AddCredentialMutation(cred, "#/register")([]byte("{}"))
		require.NoError(t, err)
		assert.Len(t, decode(t, out).Credentials, 1)
	})

	t.Run("case=oversize stored credential is rejected", func(t *testing.T) {
		t.Parallel()
		cred := newCred
		cred.PublicKey = make([]byte, identity.MaxStoredCredentialJSONBytes)
		out, err := webauthnx.AddCredentialMutation(cred, "#/register")([]byte("{}"))
		require.Error(t, err)
		assert.Nil(t, out)
		assert.Contains(t, err.Error(), "at most")
	})

	t.Run("case=legacy over-cap credentials stay removable", func(t *testing.T) {
		t.Parallel()
		overCap := many(identity.MaxWebAuthnCredentialsPerType + 1)
		overCap[0].DisplayName = strings.Repeat("a", identity.MaxCredentialDisplayNameRunes+1)
		overCap[0].PublicKey = make([]byte, identity.MaxStoredCredentialJSONBytes)
		out, err := webauthnx.RemoveCredentialMutation(
			fmt.Sprintf("%x", overCap[0].ID), 1, false, "not set up", "does not exist",
		)(configWith(t, overCap...))
		require.NoError(t, err, "removal must not enforce caps")
		assert.Len(t, decode(t, out).Credentials, identity.MaxWebAuthnCredentialsPerType)
	})
}
