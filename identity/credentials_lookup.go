// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/sha512"
	"encoding/hex"
	"time"

	"github.com/ory/kratos/text"
	"github.com/ory/kratos/ui/node"

	"github.com/ory/x/sqlxx"
)

// CredentialsConfig is the struct that is being used as part of the identity credentials.
type CredentialsLookupConfig struct {
	// List of recovery codes
	RecoveryCodes []RecoveryCode `json:"recovery_codes"`
}

// RemainingRecoveryCodes counts the backup recovery codes that have not
// been used yet. Surfaced in settings and login flows as message 1050025
// (lookup_secret_remaining) so users can regenerate before running out.
func (c *CredentialsLookupConfig) RemainingRecoveryCodes() int {
	remaining := 0
	for _, code := range c.RecoveryCodes {
		if time.Time(code.UsedAt).IsZero() {
			remaining++
		}
	}
	return remaining
}

// HashRecoveryCode returns the SHA-512 hex digest under which a lookup
// recovery code is stored. Plaintext codes are shown once at generation
// and never persisted or revealed again.
func HashRecoveryCode(code string) string {
	sum := sha512.Sum512([]byte(code))
	return hex.EncodeToString(sum[:])
}

// PlaintextCodesToNode renders freshly generated plaintext codes for the
// one-time display in the settings flow. Stored codes are hashes and
// cannot be rendered.
func PlaintextCodesToNode(codes []string) *node.Node {
	messages := make([]text.Message, len(codes))
	formatted := make([]string, len(codes))
	for k, code := range codes {
		messages[k] = *text.NewInfoSelfServiceSettingsLookupSecret(code)
		formatted[k] = code
	}

	return node.NewTextField(node.LookupCodes, text.NewInfoSelfServiceSettingsLookupSecretList(formatted, messages), node.LookupGroup).
		WithMetaLabel(text.NewInfoSelfServiceSettingsLookupSecretsLabel())
}

// RecoveryCode represents one recovery code associated with a lookup_secret credential.
//
// Recovery codes can be used once and are invalidated after use.
//
// swagger:model identityCredentialsLookupSecretCode
type RecoveryCode struct {
	// CodeHash is the SHA-512 hex digest of the recovery code.
	CodeHash string `json:"code_hash"`

	// UsedAt indicates whether and when a recovery code was used.
	UsedAt sqlxx.NullTime `json:"used_at,omitempty"`
}
