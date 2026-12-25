// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryLimiter(t *testing.T) {
	SetMemoryLimit(hashMemoryUnit) // exactly one operation
	t.Cleanup(func() { SetMemoryLimit(256 << 20) })

	release, err := acquireHashSlot(context.Background())
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = acquireHashSlot(ctx)
	assert.ErrorIs(t, err, ErrHashingBusy)
	assert.Less(t, time.Since(start), hashWaitTimeout)

	release()
	release2, err := acquireHashSlot(context.Background())
	require.NoError(t, err)
	release2()

	SetMemoryLimit(0) // disabled
	r1, err := acquireHashSlot(context.Background())
	require.NoError(t, err)
	r2, err := acquireHashSlot(context.Background())
	require.NoError(t, err)
	r1()
	r2()
}
