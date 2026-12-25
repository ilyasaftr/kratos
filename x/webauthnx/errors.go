// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package webauthnx

import (
	stderrors "errors"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/pkg/errors"

	"github.com/ory/herodot"
	"github.com/ory/jsonschema/v3"
)

var ErrNoCredentials = errors.New("required credentials not found")

func ErrNotEnoughCredentials() *jsonschema.ValidationError {
	return &jsonschema.ValidationError{Message: "unable to remove this security key because it would lock you out of your account", InstancePtr: "#/webauthn_remove"}
}

// ErrCredentialAlreadyRegistered is returned when a settings flow submits a credential whose ID
// is already registered on the identity. Compliant browsers prevent this via excludeCredentials,
// so this guards against clients that ignore the exclusion list.
func ErrCredentialAlreadyRegistered(instancePtr string) *jsonschema.ValidationError {
	return &jsonschema.ValidationError{Message: "this security key or passkey is already registered with your account", InstancePtr: instancePtr}
}

// ErrTooManyCredentials is returned when enrolling would exceed the
// per-identity, per-credential-type cap (32 passkeys / 32 security keys).
func ErrTooManyCredentials(instancePtr string) *jsonschema.ValidationError {
	return &jsonschema.ValidationError{Message: "you have reached the maximum number of security keys or passkeys for your account, remove one before adding another", InstancePtr: instancePtr}
}

// ErrCredentialCapExceeded is returned when a credential exceeds the
// display name or stored size cap; reason carries the specific limit.
func ErrCredentialCapExceeded(instancePtr string, reason error) *jsonschema.ValidationError {
	return &jsonschema.ValidationError{Message: reason.Error(), InstancePtr: instancePtr}
}

// ErrCreateCredential maps a go-webauthn CreateCredential failure to the
// HTTP error the client should see. Attestation verification failures
// (invalid or unrequested algorithm, challenge or origin mismatch, bad
// signature, policy restriction, ...) are caused by the submitted
// credential, so they are 400 Bad Request, not a server fault. Only
// failures the client cannot influence stay 500: metadata service errors,
// library/spec features this server does not implement, and any
// non-protocol error. The reason carries the protocol error's details
// only; DevInfo is logged by callers, never returned.
func ErrCreateCredential(err error) error {
	var devErr *protocol.Error
	if stderrors.As(err, &devErr) {
		switch devErr.Type {
		case protocol.ErrMetadata.Type, protocol.ErrNotImplemented.Type, protocol.ErrNotSpecImplemented.Type:
			return herodot.ErrInternalServerError().WithReasonf("Unable to create WebAuthn credential: %s", err)
		default:
			return herodot.ErrBadRequest().WithReasonf("Unable to create WebAuthn credential: %s", err)
		}
	}
	return herodot.ErrInternalServerError().WithReasonf("Unable to create WebAuthn credential: %s", err)
}
