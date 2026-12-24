// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha512"
	"fmt"
	"net/http"

	"github.com/knadh/koanf/parsers/json"

	"github.com/ory/x/httprouterx"
)

func RegisterConfigHashRoute(c Provider, router *httprouterx.RouterAdmin) {
	router.GET("/health/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if revision := c.Config().GetProvider(r.Context()).String("revision"); len(revision) > 0 {
			_, _ = fmt.Fprintf(w, "%s", revision)
		} else {
			bytes, _ := c.Config().GetProvider(r.Context()).Marshal(json.Parser())
			_, _ = fmt.Fprintf(w, "%x", sha512.Sum512(bytes))
		}
	})
}
