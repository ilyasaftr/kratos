// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package decoderx_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"
	"github.com/ory/x/decoderx"
)

// TestDecodeBodyTooLarge asserts that a body over the http.MaxBytesHandler
// limit surfaces as a clean 413 instead of leaking the internal read error
// ("unable to read body: http: request body too large") in a 400/500 body.
func TestDecodeBodyTooLarge(t *testing.T) {
	t.Parallel()

	schema := []byte(`{"type":"object","properties":{"method":{"type":"string"}}}`)
	big := strings.Repeat("a", 4096)

	for name, tc := range map[string]struct {
		contentType string
		body        string
		opts        []decoderx.HTTPDecoderOption
	}{
		"json keep body": {
			contentType: "application/json",
			body:        `{"method":"` + big + `"}`,
			opts:        []decoderx.HTTPDecoderOption{decoderx.HTTPKeepRequestBody(true), decoderx.HTTPDecoderJSONFollowsFormFormat()},
		},
		"json no keep body": {
			contentType: "application/json",
			body:        `{"method":"` + big + `"}`,
			opts:        []decoderx.HTTPDecoderOption{},
		},
		"form": {
			contentType: "application/x-www-form-urlencoded",
			body:        "method=" + big,
			opts:        []decoderx.HTTPDecoderOption{decoderx.HTTPKeepRequestBody(true)},
		},
	} {
		t.Run("case="+name, func(t *testing.T) {
			compiler, err := decoderx.HTTPRawJSONSchemaCompiler(schema)
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			req.Body = http.MaxBytesReader(rec, req.Body, 1024)

			var dest struct {
				Method string `json:"method"`
			}
			err = decoderx.Decode(req, &dest, append([]decoderx.HTTPDecoderOption{compiler}, tc.opts...)...)
			require.Error(t, err)

			var carrier herodot.StatusCodeCarrier
			require.True(t, errors.As(err, &carrier), "%+v", err)
			assert.Equal(t, http.StatusRequestEntityTooLarge, carrier.StatusCode())
			assert.NotContains(t, err.Error(), "unable to read body")
			assert.NotContains(t, err.Error(), "request body too large")
		})
	}
}
