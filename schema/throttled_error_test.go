// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/schema"
	"github.com/ory/kratos/ui/container"
	"github.com/ory/kratos/ui/node"
)

func TestLoginThrottledErrorShape(t *testing.T) {
	err := schema.NewLoginThrottledError(1500 * time.Millisecond)
	var te *schema.LoginThrottledError
	require.True(t, errors.As(err, &te))
	assert.Equal(t, http.StatusTooManyRequests, te.StatusCode())
	assert.Equal(t, "login_throttled", te.ID())
	assert.Equal(t, 2, te.RetryAfterSeconds())
	require.Len(t, te.Messages, 1)
	assert.EqualValues(t, 4010012, te.Messages[0].ID)
	assert.Contains(t, te.Messages[0].Text, "2 seconds")

	// Browser flows surface message 4010012 on the form container instead
	// of forwarding to the error page.
	c := container.New("post")
	require.NoError(t, c.ParseError(node.PasswordGroup, err))
	require.Len(t, c.Messages, 1)
	assert.EqualValues(t, 4010012, c.Messages[0].ID)
}
