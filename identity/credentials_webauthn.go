// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/pkg/errors"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/x/webauthnx/aaguid"
)

// CredentialsWebAuthnConfig is the struct that is being used as part of the identity credentials.
//
// The user handle is stored per credential (see
// CredentialWebAuthn.UserHandle), never on the config: each credential is
// bound to the handle its registration ceremony used, and that binding is
// the single source of truth.
type CredentialsWebAuthnConfig struct {
	// List of webauthn credentials.
	Credentials CredentialsWebAuthn `json:"credentials"`
}

// Credential caps, enforced when a credential is first stored (settings
// enrollment, registration, admin import). They bound per-identity storage
// and rendering cost: at most 32 passkeys and 32 WebAuthn credentials per
// identity (the cap applies per credential type, i.e. per stored config),
// a display name of at most 128 runes, and at most 16 KiB of stored JSON
// per credential. A stored ML-DSA-87 credential (2592-byte COSE public
// key) marshals to roughly 3.9 KiB, well under the size cap; the cap
// mainly rejects attestation-bearing imports that carry large attestation
// objects or certificate chains. Caps are not enforced on removal or
// sign-count updates, so legacy over-cap credentials stay removable.
const (
	MaxWebAuthnCredentialsPerType = 32
	MaxCredentialDisplayNameRunes = 128
	MaxStoredCredentialJSONBytes  = 16 * 1024
)

// ValidateCredentialDisplayName reports whether name fits the display name
// cap of MaxCredentialDisplayNameRunes runes.
func ValidateCredentialDisplayName(name string) error {
	if utf8.RuneCountInString(name) > MaxCredentialDisplayNameRunes {
		return errors.Errorf("credential display name must be at most %d characters", MaxCredentialDisplayNameRunes)
	}
	return nil
}

// ValidateDisplayName reports whether the credential's display name fits
// the display name cap.
func (c *CredentialWebAuthn) ValidateDisplayName() error {
	if c == nil {
		return errors.New("webauthn credential is missing")
	}
	return ValidateCredentialDisplayName(c.DisplayName)
}

// ValidateStoredSize reports whether the credential's stored JSON form fits
// the MaxStoredCredentialJSONBytes cap.
func (c *CredentialWebAuthn) ValidateStoredSize() error {
	if c == nil {
		return errors.New("webauthn credential is missing")
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		return errors.Wrap(err, "unable to encode webauthn credential")
	}
	if len(encoded) > MaxStoredCredentialJSONBytes {
		return errors.Errorf("stored webauthn credential must be at most %d bytes, got %d", MaxStoredCredentialJSONBytes, len(encoded))
	}
	return nil
}

// ValidateCaps reports whether the credential fits the display name and
// stored size caps.
func (c *CredentialWebAuthn) ValidateCaps() error {
	if err := c.ValidateDisplayName(); err != nil {
		return err
	}
	return c.ValidateStoredSize()
}

// ValidateCredentialCaps reports whether the whole config fits the
// credential caps: at most MaxWebAuthnCredentialsPerType credentials, each
// within the display name and stored size caps.
func (c *CredentialsWebAuthnConfig) ValidateCredentialCaps() error {
	if c == nil {
		return errors.New("webauthn credentials config is missing")
	}
	if len(c.Credentials) > MaxWebAuthnCredentialsPerType {
		return errors.Errorf("at most %d passkeys or security keys can be registered per credential type, got %d", MaxWebAuthnCredentialsPerType, len(c.Credentials))
	}
	for k := range c.Credentials {
		if err := c.Credentials[k].ValidateCaps(); err != nil {
			return errors.Wrapf(err, "credential %d", k)
		}
	}
	return nil
}

// webAuthnUserHandleEntropyBytes is the amount of randomness in a generated
// user handle before encoding.
const webAuthnUserHandleEntropyBytes = 32

// NewWebAuthnUserHandle generates a fresh WebAuthn user handle for a
// registration ceremony: 32 bytes of crypto/rand, base64url-encoded without
// padding (43 ASCII bytes). The handle is opaque and carries no PII, and
// the encoding keeps it safe to store verbatim as a credential identifier.
// Every registration surface (passkey and webauthn, registration and
// settings) must generate handles through here so handles have one shape.
//
// It panics only if crypto/rand fails, which ceremony callers cannot
// meaningfully handle.
func NewWebAuthnUserHandle() []byte {
	raw := make([]byte, webAuthnUserHandleEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		panic(errors.Wrap(err, "unable to generate webauthn user handle"))
	}
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(encoded, raw)
	return encoded
}

// ValidateWebAuthnUserHandle reports whether userHandle is a usable WebAuthn
// user handle: between protocol.MinimumUserHandleLength and
// protocol.MaximumUserHandleLength bytes. A missing or out-of-range handle
// is always an error; handles are never synthesized from the identity ID,
// the config, or an identifier.
func ValidateWebAuthnUserHandle(userHandle []byte) error {
	if len(userHandle) < protocol.MinimumUserHandleLength || len(userHandle) > protocol.MaximumUserHandleLength {
		return errors.Errorf("webauthn user handle must be between %d and %d bytes, got %d",
			protocol.MinimumUserHandleLength, protocol.MaximumUserHandleLength, len(userHandle))
	}
	return nil
}

// ValidateUserHandle reports whether the credential carries a usable user
// handle (see ValidateWebAuthnUserHandle).
func (c *CredentialWebAuthn) ValidateUserHandle() error {
	if c == nil {
		return errors.New("webauthn credential is missing its user handle")
	}
	return ValidateWebAuthnUserHandle(c.UserHandle)
}

// ValidateUserHandles reports whether every credential in the config carries
// a usable user handle (see ValidateWebAuthnUserHandle).
func (c *CredentialsWebAuthnConfig) ValidateUserHandles() error {
	if c == nil {
		return errors.New("webauthn credentials config is missing")
	}
	for k := range c.Credentials {
		if err := c.Credentials[k].ValidateUserHandle(); err != nil {
			return errors.Wrapf(err, "credential %d", k)
		}
	}
	return nil
}

// UserHandleIdentifiers returns the exact set of user handles bound to the
// stored credentials, as identifier strings, sorted and deduplicated. It
// validates every handle first, so a config with a missing or invalid
// handle yields an error instead of a partial identifier set. Deriving
// identifier rows from this set (rather than merging) is what makes a
// removed credential's handle stop resolving while handles of remaining
// credentials keep resolving.
func (c *CredentialsWebAuthnConfig) UserHandleIdentifiers() ([]string, error) {
	if err := c.ValidateUserHandles(); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(c.Credentials))
	identifiers := make([]string, 0, len(c.Credentials))
	for k := range c.Credentials {
		handle := string(c.Credentials[k].UserHandle)
		if _, ok := seen[handle]; ok {
			continue
		}
		seen[handle] = struct{}{}
		identifiers = append(identifiers, handle)
	}
	sort.Strings(identifiers)
	return identifiers, nil
}

// swagger:model identityCredentialsWebAuthnList
type CredentialsWebAuthn []CredentialWebAuthn

// CredentialFromWebAuthn builds the stored credential from a verified
// registration ceremony result. userHandle is the handle the ceremony ran
// under (the session's user ID); it is cloned so later mutation of the
// session data cannot rewrite the binding. Callers must validate the
// handle with ValidateWebAuthnUserHandle before the ceremony.
func CredentialFromWebAuthn(credential *webauthn.Credential, isPasswordless bool, userHandle []byte) *CredentialWebAuthn {
	cred := &CredentialWebAuthn{
		ID:              credential.ID,
		PublicKey:       credential.PublicKey,
		UserHandle:      slices.Clone(userHandle),
		IsPasswordless:  isPasswordless,
		AttestationType: credential.AttestationType,
		Transport:       credential.Transport,
		AddedAt:         time.Now().UTC().Round(time.Second),
		Authenticator: &AuthenticatorWebAuthn{
			AAGUID:       credential.Authenticator.AAGUID,
			SignCount:    credential.Authenticator.SignCount,
			CloneWarning: credential.Authenticator.CloneWarning,
		},
		Flags: &CredentialWebAuthnFlags{
			UserPresent:    credential.Flags.UserPresent,
			UserVerified:   credential.Flags.UserVerified,
			BackupEligible: credential.Flags.BackupEligible,
			BackupState:    credential.Flags.BackupState,
		},
	}
	cred.Algorithm = credential.Attestation.PublicKeyAlgorithm
	if cred.Algorithm == 0 {
		cred.Algorithm = coseKeyAlgorithm(credential.PublicKey)
	}
	id := aaguid.Lookup(credential.Authenticator.AAGUID)
	if id != nil {
		cred.DisplayName = id.Name
	} else if len(credential.Authenticator.AAGUID) > 0 {
		// Unknown authenticator (for example a new ML-DSA-87 provider absent
		// from the bundled AAGUID table): show a generic name, not blank.
		cred.DisplayName = "Passkey"
	}

	return cred
}

// coseKeyAlgorithm extracts the COSE_Key "alg" member (label 3) from a
// credential public key. Returns 0 when absent or unparsable.
func coseKeyAlgorithm(publicKey []byte) int64 {
	var key map[int64]any
	if err := cbor.Unmarshal(publicKey, &key); err != nil {
		return 0
	}
	return coseInt(key[3])
}

// coseInt normalizes a CBOR integer member to int64.
func coseInt(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case uint64:
		return int64(n) // #nosec G115 -- COSE identifiers fit int64
	case float64:
		return int64(n)
	}
	return 0
}

// EffectiveAlgorithm returns the credential's COSE algorithm: the value
// recorded at registration, or the alg member of the stored COSE public
// key, or the algorithm implied by the key type/curve for classical keys
// registered before the algorithm was recorded. It returns 0 when the
// algorithm cannot be determined, which callers must treat as not allowed.
func (c *CredentialWebAuthn) EffectiveAlgorithm() int64 {
	if c.Algorithm != 0 {
		return c.Algorithm
	}
	if alg := coseKeyAlgorithm(c.PublicKey); alg != 0 {
		return alg
	}
	var key map[int64]any
	if err := cbor.Unmarshal(c.PublicKey, &key); err != nil {
		return 0
	}
	switch coseInt(key[1]) { // COSE_Key kty
	case 2: // EC2: crv (label -1) 1 = P-256, 2 = P-384
		switch coseInt(key[-1]) {
		case 1:
			return -7 // ES256
		case 2:
			return -35 // ES384
		}
	case 3: // RSA
		return -257 // RS256
	}
	return 0
}

// IsAllowedAlgorithm reports whether this stored credential may
// authenticate under the CNSA-2.0-aligned standard: ML-DSA-87 (-50) or the
// global-standard fallbacks ES256 (-7) / RS256 (-257). Middle-tier
// credentials (ML-DSA-44/65, ES384, EdDSA, unknown) are rejected at login;
// their owners re-register (dev phase, no compatibility window).
func (c *CredentialWebAuthn) IsAllowedAlgorithm() bool {
	return config.IsAllowedCredentialAlgorithm(c.EffectiveAlgorithm())
}

func (c CredentialsWebAuthn) ToWebAuthn() (result []webauthn.Credential) {
	for k := range c {
		if !c[k].IsAllowedAlgorithm() {
			continue
		}
		result = append(result, *c[k].ToWebAuthn())
	}
	return result
}

// PasswordlessOnly returns only passwordless credentials.
func (c CredentialsWebAuthn) PasswordlessOnly(authenticatorResponseFlags *protocol.AuthenticatorFlags) (result []webauthn.Credential) {
	for k, cc := range c {
		// Upgrade path for legacy webauthn credentials. Only possible if we are handling a response from an authenticator.
		if c[k].Flags == nil && authenticatorResponseFlags != nil {
			c[k].Flags = &CredentialWebAuthnFlags{
				BackupEligible: authenticatorResponseFlags.HasBackupEligible(),
				BackupState:    authenticatorResponseFlags.HasBackupState(),
			}
		}

		if cc.IsPasswordless && c[k].IsAllowedAlgorithm() {
			result = append(result, *c[k].ToWebAuthn())
		}
	}
	return result
}

// ToWebAuthnFiltered returns only the appropriate credentials for the requested
// AAL. For AAL1, only passwordless credentials are returned, for AAL2, only
// non-passwordless credentials are returned.
//
// authenticatorResponseFlags should be passed  if the response is from an authenticator. It will be used to
// upgrade legacy webauthn credentials' BackupEligible and BackupState flags.
func (c CredentialsWebAuthn) ToWebAuthnFiltered(aal AuthenticatorAssuranceLevel, authenticatorResponseFlags *protocol.AuthenticatorFlags) (result []webauthn.Credential) {
	for k, cc := range c {
		// Upgrade path for legacy webauthn credentials. Only possible if we are handling a response from an authenticator.
		if c[k].Flags == nil && authenticatorResponseFlags != nil {
			c[k].Flags = &CredentialWebAuthnFlags{
				BackupEligible: authenticatorResponseFlags.HasBackupEligible(),
				BackupState:    authenticatorResponseFlags.HasBackupState(),
			}
		}

		if c[k].IsAllowedAlgorithm() &&
			((aal == AuthenticatorAssuranceLevel1 && cc.IsPasswordless) ||
				(aal == AuthenticatorAssuranceLevel2 && !cc.IsPasswordless)) {
			result = append(result, *c[k].ToWebAuthn())
		}
	}
	return result
}

// UpdateFromLogin persists the mutable authenticator state returned by the
// go-webauthn library after a successful login assertion onto the matching
// stored credential. It implements the relying-party side of the W3C WebAuthn
// storage contract for the fields that change across assertions
// (https://www.w3.org/TR/webauthn-2/#sctn-sign-counter):
//
//   - SignCount: incremented by the library when the assertion reports a higher
//     counter; left unchanged (and CloneWarning set) when it did not advance, a
//     possible cloned authenticator.
//   - CloneWarning: persisted so the flag survives on the credential.
//   - BackupState: refreshed because it flips when the user starts or stops
//     syncing the credential (for example a device-bound passkey later added to
//     iCloud or Google). BackupEligible is immutable by spec and is left alone.
//
// It returns whether the stored config changed so the caller can skip a needless
// write.
//
// Synced passkeys (for example Apple iCloud or Google) always report
// SignCount = 0. For them go-webauthn neither advances the counter nor raises a
// clone warning, so this method is a no-op for the counter and never blocks the
// login.
func (c CredentialsWebAuthn) UpdateFromLogin(updated *webauthn.Credential) (changed bool) {
	if updated == nil {
		return false
	}

	for k := range c {
		if !bytes.Equal(c[k].ID, updated.ID) {
			continue
		}

		if c[k].Authenticator == nil {
			c[k].Authenticator = &AuthenticatorWebAuthn{}
		}

		// Only ever advance the counter, never lower it. go-webauthn already
		// leaves SignCount unchanged when the assertion does not advance it, so
		// in practice updated >= stored; the strict < guards against a regressing
		// counter ever weakening clone detection by writing a lower value.
		advanced := c[k].Authenticator.SignCount < updated.Authenticator.SignCount
		if advanced {
			c[k].Authenticator.SignCount = updated.Authenticator.SignCount
			changed = true
		}
		// An advancing counter clears a previous clone warning: the
		// authenticator has proven it holds the latest state, so the
		// warning must not stick forever. go-webauthn copies the stored
		// CloneWarning onto the validated credential and never clears it
		// itself, so trusting updated.CloneWarning here would persist the
		// warning through every later successful login.
		cloneWarning := updated.Authenticator.CloneWarning
		if advanced {
			cloneWarning = false
		}
		if c[k].Authenticator.CloneWarning != cloneWarning {
			c[k].Authenticator.CloneWarning = cloneWarning
			changed = true
		}

		// BackupState is the only credential flag that legitimately changes over
		// a credential's lifetime; the others are fixed at registration. Sync it
		// so the stored state stays current for later risk decisions. Legacy
		// credentials with no Flags are skipped on purpose: BackupEligible is
		// unknown for them, so we do not synthesize a Flags struct here; the
		// login filter upgrades those separately before the assertion.
		if c[k].Flags != nil && c[k].Flags.BackupState != updated.Flags.BackupState {
			c[k].Flags.BackupState = updated.Flags.BackupState
			changed = true
		}

		return changed
	}

	return false
}

func (c *CredentialWebAuthn) ToWebAuthn() *webauthn.Credential {
	wc := &webauthn.Credential{
		ID:              c.ID,
		PublicKey:       c.PublicKey,
		AttestationType: c.AttestationType,
		Transport:       c.Transport,
	}

	if c.Authenticator != nil {
		wc.Authenticator = webauthn.Authenticator{
			AAGUID:       c.Authenticator.AAGUID,
			SignCount:    c.Authenticator.SignCount,
			CloneWarning: c.Authenticator.CloneWarning,
		}
	}

	if c.Flags != nil {
		wc.Flags = webauthn.CredentialFlags{
			UserPresent:    c.Flags.UserPresent,
			UserVerified:   c.Flags.UserVerified,
			BackupEligible: c.Flags.BackupEligible,
			BackupState:    c.Flags.BackupState,
		}
	}

	if c.Attestation != nil {
		wc.Attestation = webauthn.CredentialAttestation{
			ClientDataJSON:     c.Attestation.ClientDataJSON,
			ClientDataHash:     c.Attestation.ClientDataHash,
			AuthenticatorData:  c.Attestation.AuthenticatorData,
			PublicKeyAlgorithm: c.Attestation.PublicKeyAlgorithm,
			Object:             c.Attestation.Object,
		}
	}

	return wc
}

// CredentialWebAuthn contains information about a webauthn credential.
//
// swagger:model identityCredentialsWebAuthn
type CredentialWebAuthn struct {
	ID        []byte `json:"id"`
	PublicKey []byte `json:"public_key"`
	// UserHandle is the opaque WebAuthn user handle this credential was
	// registered under, bound at registration and never rewritten. It is
	// the single source of truth for the credential's handle. Admin APIs
	// may expose it (like public_key) for import/export fidelity;
	// self-service, settings, and whoami responses must not.
	UserHandle      []byte                 `json:"user_handle"`
	AttestationType string                 `json:"attestation_type"`
	Authenticator   *AuthenticatorWebAuthn `json:"authenticator,omitempty"`
	DisplayName     string                 `json:"display_name"`
	// Algorithm is the COSE algorithm identifier of the credential public
	// key (for example -50 for ML-DSA-87, -7 for ES256), recorded at
	// registration for algorithm inventory and retirement tracking.
	Algorithm      int64                             `json:"algorithm,omitempty"`
	AddedAt        time.Time                         `json:"added_at"`
	IsPasswordless bool                              `json:"is_passwordless"`
	Flags          *CredentialWebAuthnFlags          `json:"flags,omitempty"`
	Transport      []protocol.AuthenticatorTransport `json:"transport,omitempty"`
	Attestation    *CredentialWebAuthnAttestation    `json:"attestation,omitempty"`
}

// CredentialWebAuthnFlags contains information about the flags of a webauthn credential.
//
// swagger:model identityCredentialsWebAuthnFlags
type CredentialWebAuthnFlags struct {
	UserPresent    bool `json:"user_present"`
	UserVerified   bool `json:"user_verified"`
	BackupEligible bool `json:"backup_eligible"`
	BackupState    bool `json:"backup_state"`
}

// CredentialWebAuthnAttestation contains information about attestation of a webauthn credential.
//
// swagger:model identityCredentialsWebAuthnAttestation
type CredentialWebAuthnAttestation struct {
	ClientDataJSON     []byte `json:"client_dataJSON"`
	ClientDataHash     []byte `json:"client_data_hash"`
	AuthenticatorData  []byte `json:"authenticator_data"`
	PublicKeyAlgorithm int64  `json:"public_key_algorithm"`
	Object             []byte `json:"object"`
}

// AuthenticatorWebAuthn contains information about the authenticator of a webauthn credential.
//
// swagger:model identityCredentialsWebAuthnAuthenticator
type AuthenticatorWebAuthn struct {
	AAGUID       []byte `json:"aaguid"`
	SignCount    uint32 `json:"sign_count"`
	CloneWarning bool   `json:"clone_warning"`
}
