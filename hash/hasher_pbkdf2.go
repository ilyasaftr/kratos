// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"fmt"

	"github.com/pkg/errors"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/x/otelx"
)

// Pbkdf2 is the only password hasher: PBKDF2-HMAC-SHA-512
// (CNSA-2.0-aligned). bcrypt/argon2/scrypt and weaker PBKDF2 digests are
// neither generated nor verified; stored hashes in those formats fail
// closed and their owners reset their password (dev phase).
type Pbkdf2 struct {
	c config.Provider
}

func NewHasherPbkdf2(c config.Provider) *Pbkdf2 {
	return &Pbkdf2{c: c}
}

func (h *Pbkdf2) Generate(ctx context.Context, password []byte) (_ []byte, err error) {
	conf := h.c.Config().HasherPbkdf2(ctx)
	_, span := otel.GetTracerProvider().Tracer(tracingComponent).Start(ctx, "hash.Generate", trace.WithAttributes(
		attribute.String("hash.type", "pbkdf2-sha512"),
		attribute.String("hash.config", fmt.Sprintf("%#v", conf)),
	))
	defer otelx.End(span, &err)

	salt := make([]byte, conf.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, errors.WithStack(err)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	SetMemoryLimit(h.c.Config().HasherMemoryLimit(ctx))
	release, err := acquireHashSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	key, err := pbkdf2.Key(sha512.New, string(password), salt, int(conf.Iterations), int(conf.KeyLength))
	if err != nil {
		return nil, errors.WithStack(err)
	}

	var b bytes.Buffer
	if _, err := fmt.Fprintf(
		&b,
		"$pbkdf2-sha512$i=%d,l=%d$%s$%s",
		conf.Iterations,
		conf.KeyLength,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	); err != nil {
		return nil, errors.WithStack(err)
	}
	return b.Bytes(), nil
}

// Understands reports whether hash is a PBKDF2-HMAC-SHA-512 hash at or
// above the configured parameters. Weaker parameters return false so the
// login path rehashes at current strength.
func (h *Pbkdf2) Understands(hash []byte) bool {
	p, salt, _, err := decodePbkdf2Hash(string(hash))
	if err != nil {
		return false
	}
	conf := h.c.Config().HasherPbkdf2(context.Background())
	return p.Iterations >= conf.Iterations &&
		p.KeyLength >= conf.KeyLength &&
		len(salt) >= int(conf.SaltLength)
}
