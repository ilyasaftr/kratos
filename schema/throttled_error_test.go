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

func TestHashingBusyErrorShape(t *testing.T) {
	err := schema.NewHashingBusyError()
	var be *schema.HashingBusyError
	require.True(t, errors.As(err, &be))
	assert.Equal(t, http.StatusTooManyRequests, be.StatusCode())
	assert.Equal(t, "hashing_busy", be.ID())
	assert.Equal(t, 5, be.RetryAfterSeconds())
	require.Len(t, be.Messages, 1)
	assert.EqualValues(t, 4010013, be.Messages[0].ID)

	// Distinct from throttling: no failed attempt happened.
	var te *schema.LoginThrottledError
	assert.False(t, errors.As(err, &te))

	c := container.New("post")
	require.NoError(t, c.ParseError(node.PasswordGroup, err))
	require.Len(t, c.Messages, 1)
	assert.EqualValues(t, 4010013, c.Messages[0].ID)
}
