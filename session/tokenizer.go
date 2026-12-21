// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"encoding/json"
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

// signingKey loads the template's JWKS (file:// or base64:// only, as
// before) and returns the first private key in the set. The set is
// parsed with go-jose so post-quantum AKP keys (ML-DSA-44/65/87,
// RFC 9964) work next to the classical key types; this mirrors the
// Ory Enterprise v26.4.30 session tokenizer shape, where the
// template's jwks_url carries an AKP JWK with alg ML-DSA-44/65/87
// and no other configuration changes. To rotate, prepend the new
// key: the first private key signs, older keys stay in the set for
// verifiers until every token they signed has expired.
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
	if key.Algorithm == "" {
		return errors.WithStack(herodot.ErrBadRequest().WithReasonf("The JSON Web Key must include a valid \"alg\" parameter but \"%s\" was given.", key.Algorithm))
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
