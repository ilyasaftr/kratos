// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dgraph-io/ristretto/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
	"github.com/tidwall/gjson"
	"go.opentelemetry.io/otel/trace"

	"github.com/ory/herodot"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/x/events"
	"github.com/ory/x/fetcher"
	"github.com/ory/x/httpx"
	"github.com/ory/x/jsonnetsecure"
	"github.com/ory/x/otelx"
)

type (
	tokenizerDependencies interface {
		jsonnetsecure.VMProvider
		otelx.Provider
		httpx.ClientProvider
		config.Provider
	}
	Tokenizer struct {
		r       tokenizerDependencies
		nowFunc func() time.Time
		cache   *ristretto.Cache[[]byte, []byte]
	}
	TokenizerProvider interface {
		SessionTokenizer() *Tokenizer
	}
)

func NewTokenizer(r tokenizerDependencies) *Tokenizer {
	cache, _ := ristretto.NewCache(&ristretto.Config[[]byte, []byte]{
		MaxCost:     50 << 20, // 50MB,
		NumCounters: 500_000,  // 1kB per snippet -> 50k snippets -> 500k counters
		BufferItems: 64,
	})
	return &Tokenizer{r: r, nowFunc: time.Now, cache: cache}
}

func (s *Tokenizer) SetNowFunc(t func() time.Time) {
	s.nowFunc = t
}

func SetSubjectClaim(claims map[string]any, session *Session, subjectSource string) error {
	switch subjectSource {
	case "", "id":
		claims["sub"] = session.IdentityID.String()
	case "external_id":
		if session.Identity.ExternalID == "" {
			return errors.WithStack(herodot.ErrBadRequest().WithReasonf("The session's identity does not have an external ID set, but it is required for the subject claim."))
		}
		claims["sub"] = session.Identity.ExternalID.String()
	default:
		return errors.WithStack(herodot.ErrBadRequest().WithReasonf("Unknown subject source %q", subjectSource))
	}
	return nil
}

// signingKey loads the template's JWKS (file:// or base64:// only) and
// returns the first private key in the set. Kratos signs tokenized
// sessions itself, so the key must be ML-DSA-87 (AKP, RFC 9964): any
// other algorithm, including middle-tier ML-DSA-44/65 and classical
// ES256/RS256, is rejected fail-closed (CNSA-2.0-aligned). To rotate,
// prepend the new key: the first private key signs, older keys stay in
// the set for verifiers until every token they signed has expired.
func (s *Tokenizer) signingKey(ctx context.Context, jwksURL string) (*jose.JSONWebKey, error) {
	raw, err := fetcher.NewFetcher(
		fetcher.WithCache(s.cache, time.Hour),
		fetcher.WithAllowedSchemes("file", "base64"), // HTTP(S) makes no sense here.
	).FetchBytes(ctx, jwksURL)
	if err != nil {
		return nil, err
	}

	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		// A key whose alg claims ML-DSA-87 but whose key material is a
		// different type or parameter set (for example an ML-DSA-44 AKP
		// key relabelled ML-DSA-87) already fails to decode in go-jose,
		// because the public key does not match the one derived from the
		// private seed under ML-DSA-87 parameters. Report that as the
		// key-type mismatch it is instead of a generic decode failure.
		if mismatch := signingKeyTypeMismatch(raw); mismatch != "" {
			return nil, errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("%s", mismatch))
		}
		return nil, errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("Unable to decode the JSON Web Key Set at the tokenizer jwks_url."))
	}
	for i := range set.Keys {
		if !set.Keys[i].IsPublic() {
			return &set.Keys[i], nil
		}
	}
	return nil, errors.WithStack(herodot.ErrBadRequest().WithReasonf("Could not find key a suitable key for tokenization in the JWKS url."))
}

func (s *Tokenizer) TokenizeSession(ctx context.Context, template string, session *Session) (err error) {
	ctx, span := s.r.Tracer(ctx).Tracer().Start(ctx, "sessions.ManagerHTTP.TokenizeSession")
	defer otelx.End(span, &err)

	tpl, err := s.r.Config().TokenizeTemplate(ctx, template)
	if err != nil {
		return err
	}

	key, err := s.signingKey(ctx, tpl.JWKSURL)
	if err != nil {
		return err
	}
	if key.Algorithm != "ML-DSA-87" {
		return errors.WithStack(herodot.ErrBadRequest().WithReasonf("The JSON Web Key must use alg \"ML-DSA-87\" but \"%s\" was given.", key.Algorithm))
	}
	// The alg label alone is not trusted: the key material itself must be
	// an ML-DSA-87 private key. A classical or middle-tier key relabelled
	// ML-DSA-87 (for example an EC key with alg ML-DSA-87, which go-jose
	// happily decodes) is rejected fail-closed.
	priv, ok := key.Key.(*mldsa.PrivateKey)
	if !ok {
		return errors.WithStack(herodot.ErrBadRequest().WithReasonf("The JSON Web Key alg \"ML-DSA-87\" does not match the key type %T: session tokenization requires an ML-DSA-87 private key.", key.Key))
	}
	if params := priv.PublicKey().Parameters(); params != mldsa.MLDSA87() {
		return errors.WithStack(herodot.ErrBadRequest().WithReasonf("The JSON Web Key alg \"ML-DSA-87\" does not match the key type %s: session tokenization requires an ML-DSA-87 private key.", params))
	}

	vm, err := s.r.JsonnetVM(ctx)
	if err != nil {
		return err
	}

	now := s.nowFunc()
	claims := map[string]any{
		"jti": uuid.Must(uuid.NewV4()).String(),
		"iss": s.r.Config().SelfPublicURL(ctx).String(),
		"exp": now.Add(tpl.TTL).Unix(),
		"sid": session.ID.String(),
		"nbf": now.Unix(),
		"iat": now.Unix(),
	}

	if err = SetSubjectClaim(claims, session, tpl.SubjectSource); err != nil {
		return err
	}

	if mapper := tpl.ClaimsMapperURL; len(mapper) > 0 {
		sessionRaw, err := json.Marshal(session)
		if err != nil {
			return errors.WithStack(herodot.ErrInternalServerError().WithWrap(err).WithReasonf("Unable to encode session to JSON."))
		}

		claimsRaw, err := json.Marshal(&claims)
		if err != nil {
			return errors.WithStack(herodot.ErrInternalServerError().WithWrap(err).WithReasonf("Unable to encode claims to JSON."))
		}

		vm.ExtCode("session", string(sessionRaw))
		vm.ExtCode("claims", string(claimsRaw))

		httpClient := s.r.HTTPClient(ctx)
		fetcher := fetcher.NewFetcher(fetcher.WithClient(httpClient), fetcher.WithCache(s.cache, 60*time.Minute))
		jsonnet, err := fetcher.FetchContext(ctx, mapper)
		if err != nil {
			return err
		}
		evaluated, err := vm.EvaluateAnonymousSnippet(tpl.ClaimsMapperURL, jsonnet.String())
		if err != nil {
			trace.SpanFromContext(ctx).AddEvent(events.NewJsonnetMappingFailed(
				ctx, err, jsonnet.Bytes(), evaluated, "", "",
			))
			return errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithDebug(err.Error()).WithReasonf("Unable to execute tokenizer JsonNet."))
		}

		evaluatedClaims := gjson.Get(evaluated, "claims")
		if !evaluatedClaims.IsObject() {
			trace.SpanFromContext(ctx).AddEvent(events.NewJsonnetMappingFailed(
				ctx, err, jsonnet.Bytes(), evaluated, "", "",
			))
			return errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("Expected tokenizer JsonNet to return a claims object but it did not."))
		}

		if err := json.Unmarshal([]byte(evaluatedClaims.Raw), &claims); err != nil {
			return errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("Unable to encode tokenized claims."))
		}
	}
	if err = SetSubjectClaim(claims, session, tpl.SubjectSource); err != nil {
		return err
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return errors.WithStack(herodot.ErrInternalServerError().WithWrap(err).WithReasonf("Unable to encode tokenized claims."))
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Algorithm), Key: key.Key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", key.KeyID),
	)
	if err != nil {
		return errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("Unable to sign JSON Web Token."))
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("Unable to sign JSON Web Token."))
	}
	result, err := signed.CompactSerialize()
	if err != nil {
		return errors.WithStack(herodot.ErrBadRequest().WithWrap(err).WithReasonf("Unable to sign JSON Web Token."))
	}

	trace.SpanFromContext(ctx).AddEvent(events.NewSessionJWTIssued(ctx, session.ID, session.IdentityID, tpl.TTL))
	session.Tokenized = result
	return nil
}

// signingKeyTypeMismatch inspects the raw JWKS for a private key that
// claims alg ML-DSA-87 while its key type or public key size says
// otherwise, and returns a human-readable mismatch reason, or "" if the
// set contains no such key. It only diagnoses decode failures; keys that
// decode are checked by type assertion in TokenizeSession.
func signingKeyTypeMismatch(raw []byte) string {
	var set struct {
		Keys []struct {
			KeyType   string `json:"kty"`
			Algorithm string `json:"alg"`
			Public    string `json:"pub"`
			Private   string `json:"priv"`
			D         string `json:"d"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return ""
	}
	for _, k := range set.Keys {
		if k.Private == "" && k.D == "" {
			continue // Public key, not the signing key.
		}
		if k.Algorithm != "ML-DSA-87" {
			return ""
		}
		if k.KeyType != "AKP" {
			return fmt.Sprintf("The JSON Web Key alg \"ML-DSA-87\" does not match the key type %q: session tokenization requires an ML-DSA-87 private key.", k.KeyType)
		}
		if k.Public != "" {
			pub, err := base64.RawURLEncoding.DecodeString(k.Public)
			if err == nil && len(pub) != mldsa.MLDSA87().PublicKeySize() {
				return fmt.Sprintf("The JSON Web Key alg \"ML-DSA-87\" does not match the key type: the AKP public key is %d bytes, not the %d bytes of ML-DSA-87.", len(pub), mldsa.MLDSA87().PublicKeySize())
			}
		}
		return ""
	}
	return ""
}
