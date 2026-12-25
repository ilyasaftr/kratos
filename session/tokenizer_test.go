// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/pkg/testhelpers"
	"github.com/ory/kratos/session"
	"github.com/ory/x/configx"
	"github.com/ory/x/contextx"
)

//go:embed stub/jwk.mldsa87.json
var mldsa87Key []byte

func setTokenizeConfig(ctx context.Context, templateID, keyFile, mapper string) context.Context {
	return contextx.WithConfigValue(ctx, config.ViperKeySessionTokenizerTemplates+"."+templateID, &config.SessionTokenizeFormat{
		TTL:             time.Minute,
		JWKSURL:         "file://stub/" + keyFile,
		ClaimsMapperURL: mapper,
	})
}
func setTokenizeConfigWitSubjectSource(ctx context.Context, templateID, keyFile, mapper, subjectSource string) context.Context {
	return contextx.WithConfigValue(ctx, config.ViperKeySessionTokenizerTemplates+"."+templateID, &config.SessionTokenizeFormat{
		TTL:             time.Minute,
		JWKSURL:         "file://stub/" + keyFile,
		ClaimsMapperURL: mapper,
		SubjectSource:   subjectSource,
	})
}

func TestTokenizer(t *testing.T) {
	t.Parallel()

	_, reg := pkg.NewFastRegistryWithMocks(t,
		configx.WithValue(config.ViperKeyPublicBaseURL, "http://localhost/"),
		configx.WithValues(testhelpers.DefaultIdentitySchemaConfig("file://./stub/identity.schema.json")),
	)
	tkn := session.NewTokenizer(reg)
	nowDate := time.Date(2023, 02, 01, 00, 00, 00, 0, time.UTC)
	tkn.SetNowFunc(func() time.Time {
		return nowDate.Round(time.Second)
	})

	r := httptest.NewRequest("GET", "/sessions/whoami", nil)
	i := identity.NewIdentity("default")
	i.ID = uuid.FromStringOrNil("7458af86-c1d8-401c-978a-8da89133f78b")
	i.ExternalID = "external-id"
	i.NID = uuid.Must(uuid.NewV4())

	s, err := testhelpers.NewActiveSession(r, reg, i, time.Now(), identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)
	require.NoError(t, err)
	s.ID = uuid.FromStringOrNil("432caf86-c1d8-401c-978a-8da89133f78b")

	iWithoutExtID := identity.NewIdentity("default")
	iWithoutExtID.ID = uuid.FromStringOrNil("710678c5-7761-455a-9e3b-be66e3019da2")
	iWithoutExtID.NID = i.NID

	s2, err := testhelpers.NewActiveSession(r, reg, iWithoutExtID, time.Now(), identity.CredentialsTypePassword, identity.AuthenticatorAssuranceLevel1)
	require.NoError(t, err)
	s2.ID = uuid.FromStringOrNil("44de370d-c8ae-4e2c-b943-5e9d9cc385da")

	verifyMLDSA87 := func(t *testing.T) map[string]any {
		t.Helper()
		var set jose.JSONWebKeySet
		require.NoError(t, json.Unmarshal(mldsa87Key, &set))
		parsed, err := jose.ParseSigned(s.Tokenized, []jose.SignatureAlgorithm{jose.MLDSA87})
		require.NoError(t, err)
		require.Len(t, parsed.Signatures, 1)
		assert.Equal(t, "ML-DSA-87", parsed.Signatures[0].Header.Algorithm)
		assert.Equal(t, "mldsa87-tokenizer-test", parsed.Signatures[0].Header.KeyID)
		payload, err := parsed.Verify(set.Keys[0].Public())
		require.NoError(t, err)
		var claims map[string]any
		require.NoError(t, json.Unmarshal(payload, &claims))
		return claims
	}

	t.Run("case=mldsa87-without-jsonnet", func(t *testing.T) {
		tid := "mldsa87-no-template"
		ctx := setTokenizeConfig(t.Context(), tid, "jwk.mldsa87.json", "")
		require.NoError(t, tkn.TokenizeSession(ctx, tid, s))
		claims := verifyMLDSA87(t)
		assert.Equal(t, i.ID.String(), claims["sub"])
		assert.Equal(t, s.ID.String(), claims["sid"])
		assert.NotEmpty(t, claims["jti"])
		assert.EqualValues(t, nowDate.Add(time.Minute).Unix(), claims["exp"])
		// ML-DSA-87 signature segment alone is ~6.2 KiB base64url.
		assert.Greater(t, len(s.Tokenized), 6000)
	})

	t.Run("case=mldsa87-with-jsonnet", func(t *testing.T) {
		tid := "mldsa87-template"
		ctx := setTokenizeConfigWitSubjectSource(t.Context(), tid, "jwk.mldsa87.json", "file://stub/rs512-template.jsonnet", "id")
		require.NoError(t, tkn.TokenizeSession(ctx, tid, s))
		claims := verifyMLDSA87(t)
		assert.Equal(t, i.ID.String(), claims["sub"])
	})

	t.Run("case=mldsa87-with-external_id-in-sub", func(t *testing.T) {
		tid := "mldsa87-template"
		ctx := setTokenizeConfigWitSubjectSource(t.Context(), tid, "jwk.mldsa87.json", "file://stub/rs512-template.jsonnet", "external_id")
		require.NoError(t, tkn.TokenizeSession(ctx, tid, s))
		claims := verifyMLDSA87(t)
		assert.Equal(t, "external-id", claims["sub"])
	})

	t.Run("case=mldsa87-with-empty-external_id-in-sub", func(t *testing.T) {
		tid := "mldsa87-template"
		ctx := setTokenizeConfigWitSubjectSource(t.Context(), tid, "jwk.mldsa87.json", "file://stub/rs512-template.jsonnet", "external_id")
		require.Error(t, tkn.TokenizeSession(ctx, tid, s2))
	})

	// Classical and middle-tier signing keys are rejected fail-closed.
	// (Rejection fixtures only.)
	for _, keyFile := range []string{"jwk.es256.json", "jwk.es512.json", "jwk.rs512.json", "jwk.mldsa44.json", "jwk.es512.broken.json"} {
		t.Run("case=rejected-key-"+keyFile, func(t *testing.T) {
			tid := "rejected-template"
			ctx := setTokenizeConfig(t.Context(), tid, keyFile, "")
			err := tkn.TokenizeSession(ctx, tid, s)
			require.Error(t, err)
		})
	}

	// A spoofed alg label is not trusted: classical and middle-tier key
	// material relabelled ML-DSA-87 is rejected with a key-type mismatch
	// reason. (Rejection fixtures only.)
	for _, keyFile := range []string{"jwk.es256-spoofed-mldsa87.json", "jwk.mldsa44-spoofed-mldsa87.json"} {
		t.Run("case=spoofed-alg-"+keyFile, func(t *testing.T) {
			tid := "spoofed-template"
			ctx := setTokenizeConfig(t.Context(), tid, keyFile, "")
			err := tkn.TokenizeSession(ctx, tid, s)
			var herr *herodot.DefaultError
			require.ErrorAs(t, err, &herr)
			assert.Equal(t, 400, herr.CodeField)
			assert.Contains(t, herr.ReasonField, "does not match the key type")
		})
	}
}
