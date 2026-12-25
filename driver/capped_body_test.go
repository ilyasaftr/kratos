// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCappedBody(t *testing.T) {
	b := &cappedBody{ReadCloser: io.NopCloser(strings.NewReader("12345")), remaining: 5}
	out, err := io.ReadAll(b)
	require.NoError(t, err)
	assert.Equal(t, "12345", string(out))

	b = &cappedBody{ReadCloser: io.NopCloser(strings.NewReader("123456")), remaining: 5}
	_, err = io.ReadAll(b)
	assert.Error(t, err)
}
