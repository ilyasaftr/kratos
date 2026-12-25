// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package totp_test

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	stdtotp "github.com/pquerna/otp/totp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/contextx"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/selfservice/strategy/totp"
)

func TestGenerator(t *testing.T) {
	_, reg := pkg.NewFastRegistryWithMocks(t)

	t.Run("no issuer set", func(t *testing.T) {
		key, err := totp.NewKey(t.Context(), "foo", reg)
		require.NoError(t, err)
		assert.Equal(t, reg.Config().SelfPublicURL(t.Context()).Hostname(), key.Issuer(), "if issuer is not set explicitly it should be the public URL")
	})

	t.Run("custom issuer set", func(t *testing.T) {
		ctx := contextx.WithConfigValue(t.Context(), config.ViperKeyTOTPIssuer, "foobar.com")

		key, err := totp.NewKey(ctx, "foo", reg)
		require.NoError(t, err)
		assert.Equal(t, "foobar.com", key.Issuer(), "if issuer is set explicitly it should be the correct value")
		assert.Equal(t, "foo", key.AccountName())
	})

	t.Run("pinned to HMAC-SHA-512 with a 64-byte secret", func(t *testing.T) {
		key, err := totp.NewKey(t.Context(), "foo", reg)
		require.NoError(t, err)
		assert.Equal(t, otp.AlgorithmSHA512, totp.Algorithm, "CNSA guard: TOTP stays HMAC-SHA-512")
		assert.Equal(t, otp.AlgorithmSHA512, key.Algorithm())
		assert.Contains(t, key.URL(), "algorithm=SHA512")
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(key.Secret())
		require.NoError(t, err)
		assert.Len(t, secret, 64)

		code, err := stdtotp.GenerateCodeCustom(key.Secret(), time.Now(), stdtotp.ValidateOpts{
			Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA512,
		})
		require.NoError(t, err)
		assert.True(t, totp.ValidateCode(code, key))

		// A SHA-1 key (no algorithm parameter, the old default) is rejected
		// fail-closed even with a code that is valid under SHA-1.
		sha1Key, err := otp.NewKeyFromURL("otpauth://totp/foo?secret=" + key.Secret() + "&issuer=foobar.com")
		require.NoError(t, err)
		sha1Code, err := stdtotp.GenerateCode(key.Secret(), time.Now())
		require.NoError(t, err)
		assert.False(t, totp.ValidateCode(sha1Code, sha1Key))
		assert.False(t, totp.ValidateCode(code, sha1Key))
	})

	t.Run("generate HTML image", func(t *testing.T) {
		key, err := totp.NewKey(t.Context(), "foo", reg)
		require.NoError(t, err)

		img, err := totp.KeyToHTMLImage(key)
		require.NoError(t, err)
		assert.Truef(t, strings.HasPrefix(img, "data:image/png;base64,"), "image is a base64 encoded png: %s", img)
	})
}
