// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/x/otelx"
)

var (
	ErrInvalidHash               = errors.New("the encoded hash is not in the correct format")
	ErrMismatchedHashAndPassword = errors.New("passwords do not match")
)

// IsPbkdf2Hash reports whether hash is a PBKDF2-HMAC-SHA-512 hash, the
// only password hash format generated or verified.
func IsPbkdf2Hash(hash []byte) bool {
	return isPbkdf2Hash.Match(hash)
}

var isPbkdf2Hash = regexp.MustCompile(`^\$pbkdf2-sha512\$`)

// Compare verifies password against a stored PBKDF2-HMAC-SHA-512 hash.
// Any other format (bcrypt, argon2, scrypt, weaker PBKDF2 digests,
// imported legacy hashes) is rejected fail-closed.
func Compare(ctx context.Context, password, hash []byte) (err error) {
	ctx, span := otel.GetTracerProvider().Tracer(tracingComponent).Start(ctx, "hash.Compare")
	defer otelx.End(span, &err)
	span.SetAttributes(attribute.String("hash.type", "pbkdf2-sha512"))

	p, salt, expected, err := decodePbkdf2Hash(string(hash))
	if err != nil {
		return err
	}
	release, err := acquireHashSlot(ctx)
	if err != nil {
		return err
	}
	defer release()
	actual, err := pbkdf2.Key(sha512.New, string(password), salt, int(p.Iterations), int(p.KeyLength))
	if err != nil {
		return errors.WithStack(err)
	}
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return errors.WithStack(ErrMismatchedHashAndPassword)
	}
	return nil
}

type pbkdf2Params struct {
	Iterations uint32
	KeyLength  uint32
}

// decodePbkdf2Hash decodes $pbkdf2-sha512$i=<iterations>,l=<length>$<salt>$<hash>.
// Other digests are rejected: only HMAC-SHA-512 is accepted.
func decodePbkdf2Hash(encodedHash string) (p *pbkdf2Params, salt, hash []byte, err error) {
	parts := strings.Split(encodedHash, "$")
	// ["", "pbkdf2-sha512", "i=...,l=...", salt, hash]
	if len(parts) != 5 || parts[1] != "pbkdf2-sha512" {
		return nil, nil, nil, errors.WithStack(ErrInvalidHash)
	}
	p = new(pbkdf2Params)
	for _, kv := range strings.Split(parts[2], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, nil, nil, errors.WithStack(ErrInvalidHash)
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, nil, nil, errors.WithStack(ErrInvalidHash)
		}
		switch k {
		case "i":
			p.Iterations = uint32(n)
		case "l":
			p.KeyLength = uint32(n)
		default:
			return nil, nil, nil, errors.WithStack(ErrInvalidHash)
		}
	}
	if err := validatePbkdf2Params(p.Iterations); err != nil {
		return nil, nil, nil, err
	}
	if p.KeyLength == 0 || p.KeyLength > 128 {
		return nil, nil, nil, errors.Wrapf(ErrHashParametersOutOfBounds, "pbkdf2 l=%d not in [1, 128]", p.KeyLength)
	}
	salt, err = decodeBase64(parts[3])
	if err != nil {
		return nil, nil, nil, errors.WithStack(ErrInvalidHash)
	}
	hash, err = decodeBase64(parts[4])
	if err != nil {
		return nil, nil, nil, errors.WithStack(ErrInvalidHash)
	}
	if len(hash) != int(p.KeyLength) {
		return nil, nil, nil, errors.WithStack(ErrInvalidHash)
	}
	return p, salt, hash, nil
}

// decodeBase64 accepts padded and unpadded standard base64, so hashes
// produced by external PBKDF2-HMAC-SHA-512 tooling import cleanly.
func decodeBase64(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}
