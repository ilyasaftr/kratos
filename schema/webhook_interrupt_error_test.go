// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/text"
)

func TestWebhookInterruptError(t *testing.T) {
	err := NewWebhookInterruptError([]*ValidationError{
		NewHookValidationError("#/traits/username", "a webhook target returned an error",
			text.Messages{{ID: 1234, Type: "error", Text: "blocked by policy"}}),
	})
	var we *WebhookInterruptError
	require.ErrorAs(t, err, &we)
	assert.Equal(t, http.StatusBadRequest, we.StatusCode())
	assert.Equal(t, "webhook_flow_interrupted", we.ID())
	assert.Equal(t, "blocked by policy", we.Reason())
	assert.Contains(t, we.Error(), "blocked by policy")
}
