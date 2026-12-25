// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package webauthnx

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/x/httprouterx"
)

//go:embed js/webauthn.js
var jsOnLoad []byte

const (
	ScriptURL = "/.well-known/ory/webauthn.js"

	// RelatedOriginsURL is the WebAuthn related origins endpoint. A
	// relying party whose RP ID is used from several origins lists them
	// here so browsers and platform authenticators can discover that the
	// origins are related to the RP ID.
	//
	// See https://w3c.github.io/webauthn/#sctn-related-origins.
	RelatedOriginsURL = "/.well-known/webauthn"
)

type dependencies interface {
	config.Provider
}

// swagger:model webAuthnJavaScript
//
//nolint:deadcode,unused
//lint:ignore U1000 Used to generate Swagger and OpenAPI definitions
type webAuthnJavaScript string

// WebAuthn related origins response.
//
// swagger:model webAuthnRelatedOrigins
type webAuthnRelatedOrigins struct {
	// The origins related to the WebAuthn and passkey relying party IDs,
	// for the methods that are enabled.
	Origins []string `json:"origins"`
}

// relatedOrigins returns the deduplicated union of the effective RP
// origins of the enabled passkey and WebAuthn methods, passkey first.
// Disabled methods contribute nothing, so their origins are never
// advertised.
func relatedOrigins(ctx context.Context, conf *config.Config) []string {
	origins := []string{}
	seen := map[string]bool{}
	add := func(candidates []string) {
		for _, origin := range candidates {
			if origin == "" || seen[origin] {
				continue
			}
			seen[origin] = true
			origins = append(origins, origin)
		}
	}
	if conf.SelfServiceStrategy(ctx, identity.CredentialsTypePasskey.String()).Enabled {
		add(conf.PasskeyConfig(ctx).RPOrigins)
	}
	if conf.SelfServiceStrategy(ctx, identity.CredentialsTypeWebAuthn.String()).Enabled {
		add(conf.WebAuthnConfig(ctx).RPOrigins)
	}
	return origins
}

// swagger:route GET /.well-known/ory/webauthn.js frontend getWebAuthnJavaScript
//
// # Get WebAuthn JavaScript
//
// This endpoint provides JavaScript which is needed in order to perform WebAuthn login and registration.
//
// If you are building a JavaScript Browser App (e.g. in ReactJS or AngularJS) you will need to load this file:
//
//	```html
//	<script src="https://public-kratos.example.org/.well-known/ory/webauthn.js" type="script" async />
//	```
//
// More information can be found at [Ory Kratos User Login](https://www.ory.com/docs/kratos/self-service/flows/user-login) and [User Registration Documentation](https://www.ory.com/docs/kratos/self-service/flows/user-registration).
//
//	Produces:
//	- text/javascript
//
//	Schemes: http, https
//
//	Responses:
//	  200: webAuthnJavaScript
//
//	Extensions:
//	  x-ory-ratelimit-bucket: hydra-public-high

// swagger:route GET /.well-known/webauthn frontend getWebAuthnRelatedOrigins
//
// # WebAuthn Related Origins
//
// This endpoint implements the WebAuthn related origins well-known
// location. It returns the origins related to the configured passkey and
// WebAuthn relying party IDs, for the methods that are enabled, so that
// browsers and platform authenticators can discover them. It does not
// require authentication and can be fetched cross-origin.
//
//	Produces:
//	- application/json
//
//	Schemes: http, https
//
//	Responses:
//	  200: webAuthnRelatedOrigins
//	  default: errorGeneric
//
//	Extensions:
//	  x-ory-ratelimit-bucket: kratos-public-high
func RegisterWebauthnRoute(r *httprouterx.RouterPublic, d dependencies) {
	r.GET(ScriptURL, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=UTF-8")
		_, _ = w.Write(jsOnLoad)
	})
	r.GET(RelatedOriginsURL, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_ = json.NewEncoder(w).Encode(webAuthnRelatedOrigins{
			Origins: relatedOrigins(r.Context(), d.Config()),
		})
	})
}
