// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package persistence

import (
	"context"
	"time"

	"github.com/gofrs/uuid"
)

// UsedNonce records a server-issued ID token nonce that has already
// been redeemed, so the same ID token cannot be replayed into another
// flow (or the same flow twice). Only the SHA-512 hex hash of the nonce
// is stored. Rows are deleted by CleanupDatabase once ExpiresAt passes;
// ExpiresAt bounds the replay window to the later of the flow expiry
// and the ID token expiry, plus leeway.
type UsedNonce struct {
	ID         uuid.UUID `db:"id"`
	NID        uuid.UUID `db:"nid"`
	NonceHash  string    `db:"nonce_hash"`
	ProviderID string    `db:"provider_id"`
	ExpiresAt  time.Time `db:"expires_at"`
	CreatedAt  time.Time `db:"created_at"`
	UpdatedAt  time.Time `db:"updated_at"`
}

func (UsedNonce) TableName() string { return "used_nonces" }

type (
	// UsedNoncePersister stores redeemed server-issued ID token nonces.
	// CreateUsedNonce must fail with a unique-violation error when the
	// nonce hash was already recorded for the network; that is the
	// replay signal.
	UsedNoncePersister interface {
		CreateUsedNonce(ctx context.Context, n *UsedNonce) error
		DeleteExpiredUsedNonces(ctx context.Context, at time.Time, limit int) error
	}

	UsedNoncePersistenceProvider interface {
		UsedNoncePersister() UsedNoncePersister
	}
)
