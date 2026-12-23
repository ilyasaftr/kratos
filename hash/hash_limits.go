// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash

import "github.com/pkg/errors"

// ErrHashParametersOutOfBounds is returned when an imported or stored hash
// declares cost parameters that exceed the bounds enforced by this package,
// preventing attacker-controlled parameters from causing unbounded CPU
// consumption at login time.
var ErrHashParametersOutOfBounds = errors.New("hash parameters exceed allowed bounds")

// maxPbkdf2Iterations bounds PBKDF2 i. OWASP recommends 210k for
// PBKDF2-HMAC-SHA-512; 10M bounds CPU to a few seconds on modern hardware.
const maxPbkdf2Iterations uint32 = 10_000_000

func validatePbkdf2Params(iterations uint32) error {
	if iterations == 0 || iterations > maxPbkdf2Iterations {
		return errors.Wrapf(ErrHashParametersOutOfBounds, "pbkdf2 i=%d not in [1, %d]", iterations, maxPbkdf2Iterations)
	}
	return nil
}

// ValidateImportedHash checks a hash before it is persisted via the admin
// identity import API. Only PBKDF2-HMAC-SHA-512 hashes may be imported;
// every other format is rejected fail-closed.
func ValidateImportedHash(hashed []byte) error {
	if !IsPbkdf2Hash(hashed) {
		return errors.WithStack(ErrInvalidHash)
	}
	_, _, _, err := decodePbkdf2Hash(string(hashed))
	return err
}
