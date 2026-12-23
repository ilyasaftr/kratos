// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package logrusx

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPHeadersRedactedSensitiveNames(t *testing.T) {
	l := New("test", "test")
	h := http.Header{}
	h.Set("X-Webhook-Secret", "super-secret-value")
	h.Set("X-API-Key", "api-key-value")
	h.Set("Authorization", "Bearer token-value")
	h.Set("Cookie", "session=cookie-value")
	h.Set("X-Session-Token", "session-token-value")
	h.Set("Content-Type", "application/json")
	h.Set("X-Request-Id", "req-123")

	got := l.HTTPHeadersRedacted(h)
	for _, name := range []string{
		"x-webhook-secret", "x-api-key", "authorization", "cookie", "x-session-token",
	} {
		v, ok := got[name].(string)
		require.True(t, ok, "header %s present as string", name)
		assert.True(t, strings.Contains(v, "redacted"),
			"header %s must be redacted by default, got %q", name, v)
	}
	assert.Equal(t, "application/json", got["content-type"])
	assert.Equal(t, "req-123", got["x-request-id"])
}

func TestHTTPHeadersRedactedLeakSensitive(t *testing.T) {
	l := New("test", "test", LeakSensitive())
	h := http.Header{}
	h.Set("X-Webhook-Secret", "super-secret-value")
	got := l.HTTPHeadersRedacted(h)
	assert.Equal(t, []string{"super-secret-value"}, got["x-webhook-secret"])
}
