// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package passkey

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/ory/kratos/x/nosurfx"

	"github.com/pkg/errors"
	"github.com/tidwall/gjson"

	"github.com/ory/kratos/continuity"
	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/hash"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/selfservice/errorx"
	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/flow/registration"
	"github.com/ory/kratos/selfservice/flow/settings"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/ui/node"
	"github.com/ory/kratos/x"
	"github.com/ory/x/httpx"
	"github.com/ory/x/logrusx"
	"github.com/ory/x/otelx"
)

type dependencies interface {
	logrusx.Provider
	httpx.WriterProvider
	nosurfx.CSRFTokenGeneratorProvider
	nosurfx.CSRFProvider
	otelx.Provider

	config.Provider

	continuity.ManagementProvider

	x.CookieProvider

	errorx.ManagementProvider
	hash.HashProvider

	registration.HandlerProvider
	registration.HooksProvider
	registration.ErrorHandlerProvider
	registration.HookExecutorProvider
	registration.FlowPersistenceProvider

	login.HooksProvider
	login.ErrorHandlerProvider
	login.HookExecutorProvider
	login.FlowPersistenceProvider
	login.HandlerProvider

	settings.FlowPersistenceProvider
	settings.HookExecutorProvider
	settings.HooksProvider
	settings.ErrorHandlerProvider

	identity.PrivilegedPoolProvider
	identity.ValidationProvider
	identity.ActiveCredentialsCounterStrategyProvider
	identity.ManagementProvider

	session.HandlerProvider
	session.ManagementProvider
}

var (
	_ login.Strategy                    = (*Strategy)(nil)
	_ login.FlowAwareStrategy           = (*Strategy)(nil)
	_ registration.Strategy             = (*Strategy)(nil)
	_ identity.ActiveCredentialsCounter = (*Strategy)(nil)
)

type Strategy struct{ d dependencies }

func NewStrategy(d dependencies) *Strategy { return &Strategy{d: d} }

func (*Strategy) ID() identity.CredentialsType {
	return identity.CredentialsTypePasskey
}

func (*Strategy) NodeGroup() node.UiNodeGroup {
	return node.PasskeyGroup
}

// CompletedAuthenticationMethod is the flow-independent answer and is
// always AAL1: without a validated assertion in a specific flow there is
// no user-verification evidence. Registration and settings-add use this
// level as well; only a login assertion can reach AAL2, via
// CompletedAuthenticationMethodForFlow.
func (s *Strategy) CompletedAuthenticationMethod(context.Context) session.AuthenticationMethod {
	return session.AuthenticationMethod{
		Method: identity.CredentialsTypePasskey,
		AAL:    identity.AuthenticatorAssuranceLevel1,
	}
}

// CompletedAuthenticationMethodForFlow returns AAL2 only when the
// operator configured selfservice.methods.passkey.config.aal2 to
// if_user_verified and the assertion validated in this flow carried the
// user-verified flag, recorded as the JSON boolean true under
// InternalContextKeyUserVerified by loginAuthenticate. Anything else (no
// marker, false, a non-boolean value, or the default never mode) is
// AAL1. The credential algorithm plays no part: user verification is
// what elevates the login, for ES256 and ML-DSA-87 alike.
func (s *Strategy) CompletedAuthenticationMethodForFlow(ctx context.Context, f *login.Flow) session.AuthenticationMethod {
	method := s.CompletedAuthenticationMethod(ctx)
	if f == nil || s.d.Config().PasskeyAAL2(ctx) != config.PasskeyAAL2IfUserVerified {
		return method
	}
	marker := gjson.GetBytes(f.InternalContext,
		flow.PrefixInternalContextKey(s.ID(), InternalContextKeyUserVerified))
	if marker.Type == gjson.True {
		method.AAL = identity.AuthenticatorAssuranceLevel2
	}
	return method
}

func (s *Strategy) CountActiveMultiFactorCredentials(_ context.Context, _ map[identity.CredentialsType]identity.Credentials) (count int, err error) {
	return 0, nil
}

func (s *Strategy) CountActiveFirstFactorCredentials(_ context.Context, cc map[identity.CredentialsType]identity.Credentials) (count int, err error) {
	return s.countCredentials(cc)
}

func (s *Strategy) countCredentials(cc map[identity.CredentialsType]identity.Credentials) (count int, err error) {
	for _, c := range cc {
		if c.Type == s.ID() && len(c.Config) > 0 && len(strings.Join(c.Identifiers, "")) > 0 {
			var conf identity.CredentialsWebAuthnConfig
			if err = json.Unmarshal(c.Config, &conf); err != nil {
				return 0, errors.WithStack(err)
			}
			count += len(conf.Credentials)
		}
	}
	return
}
