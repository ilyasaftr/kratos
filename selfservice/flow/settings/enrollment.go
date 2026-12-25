// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package settings

import (
	"context"
	"net/http"
	"net/url"
	"slices"

	"github.com/pkg/errors"

	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/session"
	"github.com/ory/kratos/text"
	"github.com/ory/kratos/ui/node"
	"github.com/ory/x/decoderx"
	"github.com/ory/x/urlx"
)

// Forced AAL2 enrollment: when session.whoami.required_aal is aal2, an
// identity without a second factor can never satisfy whoami, and stepping
// up is impossible because there is nothing to step up with. The settings
// flow is the enrollment path out of that state, so in that specific case
// (whoami requires aal2, the session is below aal2, and the identity's
// available AAL is below aal2) settings creation, retrieval, and submission
// are not blocked outright. Instead the flow is restricted to the
// MFA-enrolling strategies (totp, lookup_secret, and webauthn when it is
// configured as a second factor rather than passwordless) until a second
// factor exists.
//
// Decision on the interaction with selfservice.flows.settings.required_aal:
// the enrollment bypass applies only to the whoami-forced case above, and
// within that case it applies regardless of the settings required_aal value
// (with highest_available the settings check would pass anyway; with aal2
// it would deadlock enrollment). If the identity already has a second
// factor, this is step-up, not enrollment: there is no bypass and the
// normal settings required_aal check blocks an AAL1 session. Operators who
// set settings.required_aal to aal2 without whoami aal2 get no enrollment
// bypass; whoami aal2 is the supported forced-enrollment configuration.

// aal2EnrollmentOnly reports whether the session is in forced AAL2
// enrollment mode. i is the identity whose credentials decide the
// available AAL; pass the freshest identity available (in NewFlow that is
// the identity being populated for, which after a successful enrollment
// already carries the new second factor even though the session object is
// stale). If i is nil, the session's identity is used.
func (h *Handler) aal2EnrollmentOnly(ctx context.Context, sess *session.Session, i *identity.Identity) (bool, error) {
	if sess == nil {
		return false, nil
	}
	if h.d.Config().SessionWhoAmIAAL(ctx) != string(identity.AuthenticatorAssuranceLevel2) {
		return false, nil
	}

	sess.SetAuthenticatorAssuranceLevel()
	if sess.AuthenticatorAssuranceLevel >= identity.AuthenticatorAssuranceLevel2 {
		return false, nil
	}

	if i == nil {
		i = sess.Identity
	}
	if i == nil {
		var err error
		i, err = h.d.PrivilegedIdentityPool().GetIdentity(ctx, sess.IdentityID, identity.ExpandNothing)
		if err != nil {
			return false, err
		}
		sess.Identity = i
	}

	// A stored available AAL of aal2 means a second factor exists: this is
	// step-up, not enrollment. Anything else is recomputed from the
	// credentials, hydrating them first when they were not loaded, mirroring
	// session.ManagerHTTP.DoesSessionSatisfy so a stale stored value cannot
	// hide a second factor (or invent one).
	if aal, ok := i.InternalAvailableAAL.ToAAL(); ok && aal == identity.AuthenticatorAssuranceLevel2 {
		return false, nil
	}
	if len(i.Credentials) == 0 {
		if err := h.d.PrivilegedIdentityPool().HydrateIdentityAssociations(ctx, i, identity.ExpandCredentials); err != nil {
			return false, err
		}
	}
	if err := i.SetAvailableAAL(ctx, h.d.IdentityManager()); err != nil {
		return false, err
	}
	available, valid := i.InternalAvailableAAL.ToAAL()
	if !valid {
		return false, errors.Errorf("unable to determine available authentication methods for identity: %s", i.ID)
	}
	return available < identity.AuthenticatorAssuranceLevel2, nil
}

// checkSettingsAAL runs the settings required_aal check unless the session
// is in forced AAL2 enrollment mode, in which case enrollment must not be
// blocked (see the package comment above). It returns whether enrollment
// mode applies.
func (h *Handler) checkSettingsAAL(ctx context.Context, sess *session.Session, opts ...session.ManagerOptions) (bool, error) {
	enrollment, err := h.aal2EnrollmentOnly(ctx, sess, nil)
	if err != nil {
		return false, err
	}
	if enrollment {
		return true, nil
	}
	if err := h.d.SessionManager().DoesSessionSatisfy(ctx, sess, h.d.Config().SelfServiceSettingsRequiredAAL(ctx), opts...); err != nil {
		return false, err
	}
	return false, nil
}

// enrollmentStrategyAllowed reports whether a settings strategy may run in
// forced AAL2 enrollment mode. Only MFA-enrolling strategies are allowed.
// WebAuthn counts only when it enrolls a second factor; with passwordless
// WebAuthn configured, a new credential is a first factor and does not
// satisfy AAL2, so it is not an enrollment path. Passkey, password,
// profile, oidc, code, and every other strategy are rejected.
func (h *Handler) enrollmentStrategyAllowed(ctx context.Context, strategyID string) bool {
	switch identity.CredentialsType(strategyID) {
	case identity.CredentialsTypeTOTP, identity.CredentialsTypeLookup:
		return true
	case identity.CredentialsTypeWebAuthn:
		return !h.d.Config().WebAuthnForPasswordless(ctx)
	default:
		return false
	}
}

// enrollmentNodeGroups are the UI node groups shown in enrollment mode:
// the default group (CSRF) plus the allowed strategies' groups.
func (h *Handler) enrollmentNodeGroups(ctx context.Context) []node.UiNodeGroup {
	groups := []node.UiNodeGroup{node.DefaultGroup, node.TOTPGroup, node.LookupGroup}
	if !h.d.Config().WebAuthnForPasswordless(ctx) {
		groups = append(groups, node.WebAuthnGroup)
	}
	return groups
}

// applyEnrollmentRestrictions filters a flow's UI to the enrollment
// strategies and injects the enrollment message (1050024) exactly once.
// It is used for flows created before enrollment mode applied; flows
// created in enrollment mode are already populated with only the allowed
// strategies, so this is a no-op for them apart from the message.
func (h *Handler) applyEnrollmentRestrictions(ctx context.Context, f *Flow) {
	allowed := h.enrollmentNodeGroups(ctx)
	nodes := f.UI.Nodes[:0]
	for _, n := range f.UI.Nodes {
		if slices.Contains(allowed, n.Group) {
			nodes = append(nodes, n)
		}
	}
	f.UI.Nodes = nodes

	if !slices.ContainsFunc(f.UI.Messages, func(m text.Message) bool {
		return m.ID == text.InfoSelfServiceSettingsAAL2EnrollmentRequired
	}) {
		f.UI.Messages.Add(text.NewInfoSelfServiceSettingsAAL2EnrollmentRequired())
	}
}

// enrollmentRemovalRequested peeks at the submit payload for removal
// actions of the otherwise-allowed strategies (unlink TOTP, disable lookup
// secrets, remove a WebAuthn credential). Enrollment mode allows enrolling
// a second factor, not removing credentials, so these are rejected even
// though their strategies are allowed. The request body is kept intact for
// the strategy decoders.
func enrollmentRemovalRequested(r *http.Request) (bool, error) {
	var p struct {
		WebAuthnRemove string `json:"webauthn_remove" form:"webauthn_remove"`
		TOTPUnlink     bool   `json:"totp_unlink" form:"totp_unlink"`
		LookupDisable  bool   `json:"lookup_secret_disable" form:"lookup_secret_disable"`
	}
	compiler, err := decoderx.HTTPRawJSONSchemaCompiler([]byte(`{
		"type": "object",
		"properties": {
			"webauthn_remove": {"type": "string"},
			"totp_unlink": {"type": "boolean"},
			"lookup_secret_disable": {"type": "boolean"}
		}
	}`))
	if err != nil {
		return false, errors.WithStack(err)
	}
	if err := decoderx.Decode(r, &p, compiler,
		decoderx.HTTPKeepRequestBody(true),
		decoderx.HTTPDecoderAllowedMethods("POST", "GET"),
		decoderx.HTTPDecoderSetValidatePayloads(false),
		decoderx.HTTPDecoderJSONFollowsFormFormat(),
	); err != nil {
		return false, errors.WithStack(err)
	}
	return p.WebAuthnRemove != "" || p.TOTPUnlink || p.LookupDisable, nil
}

// errAAL2EnrollmentRequired builds the enrollment error for a rejected
// settings submission, redirecting browsers to a fresh settings flow
// initiation (which renders the enrollment-only flow).
func (h *Handler) errAAL2EnrollmentRequired(ctx context.Context, returnTo string) error {
	u := urlx.AppendPaths(h.d.Config().SelfPublicURL(ctx), RouteInitBrowserFlow)
	if returnTo != "" {
		u.RawQuery = url.Values{"return_to": {returnTo}}.Encode()
	}
	return session.NewErrAAL2EnrollmentRequired(u.String())
}
