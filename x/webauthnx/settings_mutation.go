// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package webauthnx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/pkg/errors"

	"github.com/ory/herodot"
	"github.com/ory/kratos/identity"
)

// FirstFactorCounter is the part of identity.Manager the settings mutations
// need to count the identity's other first-factor credentials.
type FirstFactorCounter interface {
	CountActiveFirstFactorCredentials(ctx context.Context, i *identity.Identity) (int, error)
}

// CountOtherFirstFactorCredentials counts the identity's active first-factor
// credentials outside credentialType. The remove mutation combines it with
// the fresh in-lock credential list to decide whether a removal would lock
// the user out; the other types are read before the lock because they are
// not part of the mutated config.
func CountOtherFirstFactorCredentials(ctx context.Context, counter FirstFactorCounter, i *identity.Identity, credentialType identity.CredentialsType) (int, error) {
	other := *i
	other.Credentials = make(map[identity.CredentialsType]identity.Credentials, len(i.Credentials))
	for ct, cred := range i.Credentials {
		if ct != credentialType {
			other.Credentials[ct] = cred
		}
	}
	return counter.CountActiveFirstFactorCredentials(ctx, &other)
}

func decodeWebAuthnConfig(config []byte) (*identity.CredentialsWebAuthnConfig, error) {
	var cc identity.CredentialsWebAuthnConfig
	if err := json.Unmarshal(config, &cc); err != nil {
		return nil, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Unable to decode identity credentials.").WithDebug(err.Error()))
	}
	return &cc, nil
}

func encodeWebAuthnConfig(cc *identity.CredentialsWebAuthnConfig) ([]byte, error) {
	encoded, err := json.Marshal(cc)
	if err != nil {
		return nil, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Unable to encode identity credentials.").WithDebug(err.Error()))
	}
	return encoded, nil
}

// AddCredentialMutation returns the locked read-modify-write mutation that
// appends credential to the stored webauthn/passkey config. It is meant for
// PrivilegedPool.UpdateCredentialsConfig: the duplicate check runs against
// the latest committed config inside the row lock, so two concurrent
// enrollments of different credentials both survive and a concurrent
// enrollment of the same credential fails with
// ErrCredentialAlreadyRegistered instead of silently overwriting the other
// writer. The credential must carry the user handle its ceremony ran
// under; the whole resulting config is validated inside the lock, before
// the append is encoded, so a handle-less credential can never be
// persisted or ride along from a previous config. The credential caps
// (count per credential type, display name, stored size; see
// identity.MaxWebAuthnCredentialsPerType) are enforced here too, against
// the latest committed config inside the lock, so concurrent enrollments
// cannot race past the count cap. Existing credentials are not re-checked
// against the caps, so legacy over-cap credentials stay removable through
// RemoveCredentialMutation, which enforces no caps.
func AddCredentialMutation(credential identity.CredentialWebAuthn, duplicateInstancePtr string) func(config []byte) ([]byte, error) {
	return func(config []byte) ([]byte, error) {
		if err := credential.ValidateUserHandle(); err != nil {
			return nil, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Expected the credential to contain a valid user handle.").WithDebug(err.Error()))
		}
		cc, err := decodeWebAuthnConfig(config)
		if err != nil {
			return nil, err
		}
		for k := range cc.Credentials {
			if bytes.Equal(cc.Credentials[k].ID, credential.ID) {
				return nil, errors.WithStack(ErrCredentialAlreadyRegistered(duplicateInstancePtr))
			}
		}
		if len(cc.Credentials) >= identity.MaxWebAuthnCredentialsPerType {
			return nil, errors.WithStack(ErrTooManyCredentials(duplicateInstancePtr))
		}
		if err := credential.ValidateCaps(); err != nil {
			return nil, errors.WithStack(ErrCredentialCapExceeded(duplicateInstancePtr, err))
		}
		cc.Credentials = append(cc.Credentials, credential)
		if err := cc.ValidateUserHandles(); err != nil {
			return nil, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Expected every stored credential to contain a valid user handle.").WithDebug(err.Error()))
		}
		return encodeWebAuthnConfig(cc)
	}
}

// RemoveCredentialMutation returns the locked read-modify-write mutation
// that removes the credential whose hex-encoded ID is removeID from the
// stored webauthn/passkey config. Existence and lockout checks run against
// the latest committed config inside the row lock, so concurrent removals
// serialize: removing two different credentials cannot lose one removal, and
// the removal that would leave the identity without a first-factor
// credential is rejected. otherFirstFactor is the count of first-factor
// credentials outside this type (see CountOtherFirstFactorCredentials).
// When passwordlessOnly is set (webauthn), only passwordless credentials
// count as first factor and removing a non-passwordless (MFA) credential is
// always allowed; otherwise (passkey) every credential counts. Removing the
// last credential returns a nil config, which deletes the credential row.
func RemoveCredentialMutation(removeID string, otherFirstFactor int, passwordlessOnly bool, notSetUpReason, notExistReason string) func(config []byte) ([]byte, error) {
	return func(config []byte) ([]byte, error) {
		cc, err := decodeWebAuthnConfig(config)
		if err != nil {
			return nil, err
		}
		if len(cc.Credentials) == 0 {
			return nil, errors.WithStack(herodot.ErrBadRequest().WithReasonf("%s", notSetUpReason))
		}

		updated := make([]identity.CredentialWebAuthn, 0, len(cc.Credentials))
		var removed *identity.CredentialWebAuthn
		for k := range cc.Credentials {
			if fmt.Sprintf("%x", cc.Credentials[k].ID) == removeID {
				removed = &cc.Credentials[k]
			} else {
				updated = append(updated, cc.Credentials[k])
			}
		}
		if removed == nil {
			return nil, errors.WithStack(herodot.ErrBadRequest().WithReasonf("%s", notExistReason))
		}

		remainingFirstFactor := otherFirstFactor
		for _, cred := range updated {
			if !passwordlessOnly || cred.IsPasswordless {
				remainingFirstFactor++
			}
		}
		if remainingFirstFactor < 1 && (!passwordlessOnly || removed.IsPasswordless) {
			return nil, errors.WithStack(ErrNotEnoughCredentials())
		}

		if len(updated) == 0 {
			return nil, nil
		}
		cc.Credentials = updated
		if err := cc.ValidateUserHandles(); err != nil {
			return nil, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Expected every remaining credential to contain a valid user handle.").WithDebug(err.Error()))
		}
		return encodeWebAuthnConfig(cc)
	}
}
