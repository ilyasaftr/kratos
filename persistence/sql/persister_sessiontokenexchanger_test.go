// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql_test

import (
	"context"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/selfservice/sessiontokenexchange"
)

func TestPersister_SessionTokenExchange_Expiry(t *testing.T) {
	t.Parallel()

	_, reg := pkg.NewFastRegistryWithMocks(t)
	p := reg.Persister()
	ctx := context.Background()

	expire := func(flowID uuid.UUID) {
		require.NoError(t, p.GetConnection(ctx).RawQuery(
			"UPDATE session_token_exchanges SET expires_at = ? WHERE flow_id = ?",
			time.Now().UTC().Add(-time.Minute), flowID).Exec())
	}

	t.Run("case=expired code cannot be redeemed or looked up", func(t *testing.T) {
		flowID := uuid.Must(uuid.NewV4())
		e, err := p.CreateSessionTokenExchanger(ctx, flowID)
		require.NoError(t, err)
		require.True(t, e.ExpiresAt.Valid)
		assert.WithinDuration(t, time.Now().UTC().Add(sessiontokenexchange.PendingTTL), e.ExpiresAt.Time, time.Minute)

		require.NoError(t, p.UpdateSessionOnExchanger(ctx, flowID, uuid.Must(uuid.NewV4())))
		expire(flowID)

		_, err = p.GetExchangerFromCode(ctx, e.InitCode, e.ReturnToCode)
		assert.Error(t, err)
		_, err = p.GetExchangerFromCodeAllowPending(ctx, e.InitCode, e.ReturnToCode)
		assert.Error(t, err)
		_, found, err := p.CodeForFlow(ctx, flowID)
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("case=expired pending code cannot attach a session", func(t *testing.T) {
		flowID := uuid.Must(uuid.NewV4())
		_, err := p.CreateSessionTokenExchanger(ctx, flowID)
		require.NoError(t, err)
		expire(flowID)

		assert.Error(t, p.UpdateSessionOnExchanger(ctx, flowID, uuid.Must(uuid.NewV4())))
	})

	t.Run("case=attaching a session shortens expiry to the redemption window", func(t *testing.T) {
		flowID := uuid.Must(uuid.NewV4())
		e, err := p.CreateSessionTokenExchanger(ctx, flowID)
		require.NoError(t, err)
		sessionID := uuid.Must(uuid.NewV4())
		require.NoError(t, p.UpdateSessionOnExchanger(ctx, flowID, sessionID))
		// Idempotent repeat with the same session must not fail or extend.
		require.NoError(t, p.UpdateSessionOnExchanger(ctx, flowID, sessionID))
		// Rebinding to a different session is refused.
		assert.Error(t, p.UpdateSessionOnExchanger(ctx, flowID, uuid.Must(uuid.NewV4())))

		got, err := p.GetExchangerFromCode(ctx, e.InitCode, e.ReturnToCode)
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().UTC().Add(sessiontokenexchange.RedemptionTTL), got.ExpiresAt.Time, time.Minute)
		assert.True(t, got.ConsumedAt.Valid)
	})
}
