// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/persistence"
	"github.com/ory/kratos/pkg"
	"github.com/ory/x/sqlcon"
)

func TestPersister_UsedNonce(t *testing.T) {
	t.Parallel()
	_, reg := pkg.NewFastRegistryWithMocks(t)
	p := reg.Persister()
	ctx := t.Context()

	expired := &persistence.UsedNonce{
		NonceHash:  "expired-hash",
		ProviderID: "google",
		ExpiresAt:  time.Now().Add(-time.Hour),
	}
	require.NoError(t, p.CreateUsedNonce(ctx, expired))
	assert.NotZero(t, expired.ID)
	assert.NotZero(t, expired.NID)

	// The unique (nid, nonce_hash) index is the replay signal.
	err := p.CreateUsedNonce(ctx, &persistence.UsedNonce{
		NonceHash:  "expired-hash",
		ProviderID: "google",
		ExpiresAt:  time.Now().Add(time.Hour),
	})
	require.ErrorIs(t, err, sqlcon.ErrUniqueViolation())

	fresh := &persistence.UsedNonce{
		NonceHash:  "fresh-hash",
		ProviderID: "google",
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	require.NoError(t, p.CreateUsedNonce(ctx, fresh))

	require.NoError(t, p.DeleteExpiredUsedNonces(ctx, time.Now(), 100))

	var rows []persistence.UsedNonce
	require.NoError(t, p.GetConnection(ctx).All(&rows))
	require.Len(t, rows, 1)
	assert.Equal(t, "fresh-hash", rows[0].NonceHash)
}

func TestPersister_UsedNonce_Cleanup(t *testing.T) {
	t.Parallel()
	_, reg := pkg.NewFastRegistryWithMocks(t)
	p := reg.Persister()
	ctx := t.Context()

	require.NoError(t, p.CreateUsedNonce(ctx, &persistence.UsedNonce{
		NonceHash:  "cleanup-hash",
		ProviderID: "google",
		ExpiresAt:  time.Now().Add(-time.Hour),
	}))
	require.NoError(t, p.CleanupDatabase(ctx, 0, 0, reg.Config().DatabaseCleanupBatchSize(ctx)))

	var rows []persistence.UsedNonce
	require.NoError(t, p.GetConnection(ctx).All(&rows))
	assert.Empty(t, rows)
}
