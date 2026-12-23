// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"bytes"
	"context"
	"encoding/base64"
	"image/png"
	"time"

	"github.com/pkg/errors"
	"github.com/pquerna/otp"
	stdtotp "github.com/pquerna/otp/totp"

	"github.com/ory/kratos/driver/config"
)

// TOTP is pinned to HMAC-SHA-512 with a 64-byte secret
// (CNSA-2.0-aligned; no SHA-1/SHA-256 generation or validation path).
const secretSize = 64
const digits = otp.DigitsSix

// Algorithm is the only TOTP hash algorithm generated or accepted.
const Algorithm = otp.AlgorithmSHA512

// ValidateCode validates a TOTP code against a stored otpauth key. The
// key must declare algorithm=SHA512; keys without it (the SHA-1 default)
// or with any other algorithm are rejected fail-closed, and validation
// always uses HMAC-SHA-512 regardless of what the URL claims.
func ValidateCode(code string, key *otp.Key) bool {
	if key == nil || key.Algorithm() != Algorithm {
		return false
	}
	valid, err := stdtotp.ValidateCustom(code, key.Secret(), time.Now(), stdtotp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    digits,
		Algorithm: Algorithm,
	})
	return err == nil && valid
}

func NewKey(ctx context.Context, accountName string, d interface {
	config.Provider
}) (*otp.Key, error) {
	key, err := stdtotp.Generate(stdtotp.GenerateOpts{
		Issuer:      d.Config().TOTPIssuer(ctx),
		AccountName: accountName,
		SecretSize:  secretSize,
		Digits:      digits,
		Period:      30,
		Algorithm:   Algorithm,
	})
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return key, err
}

func KeyToHTMLImage(key *otp.Key) (string, error) {
	var buf bytes.Buffer
	img, err := key.Image(256, 256)
	if err != nil {
		return "", errors.WithStack(err)
	}

	if err := png.Encode(&buf, img); err != nil {
		return "", errors.WithStack(err)
	}

	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
