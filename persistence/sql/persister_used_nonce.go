// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql

import (
	"context"
	"fmt"
	"time"

	"github.com/gofrs/uuid"

	"github.com/ory/kratos/persistence"
	"github.com/ory/x/otelx"
	"github.com/ory/x/sqlcon"
)

var _ persistence.UsedNoncePersister = new(Persister)

// CreateUsedNonce atomically records a redeemed server-issued nonce.
// The unique index on (nid, nonce_hash) makes a second insert for the
// same nonce fail with a unique violation, which callers treat as a
// replay rejection.
func (p *Persister) CreateUsedNonce(ctx context.Context, n *persistence.UsedNonce) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.CreateUsedNonce")
	defer otelx.End(span, &err)

	n.ID = uuid.Must(uuid.NewV4())
	n.NID = p.NetworkID(ctx)
	n.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	n.UpdatedAt = n.CreatedAt
	n.ExpiresAt = n.ExpiresAt.UTC().Truncate(time.Microsecond)

	return sqlcon.HandleError(p.GetConnection(ctx).Create(n))
}

func (p *Persister) DeleteExpiredUsedNonces(ctx context.Context, at time.Time, limit int) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.DeleteExpiredUsedNonces")
	defer otelx.End(span, &err)

	//#nosec G201 -- TableName is static
	err = p.GetConnection(ctx).RawQuery(fmt.Sprintf(
		"DELETE FROM %[1]s WHERE id in (SELECT id FROM (SELECT id FROM %[1]s WHERE expires_at <= ? and nid = ? ORDER BY expires_at ASC LIMIT ?) AS s)",
		persistence.UsedNonce{}.TableName(),
	),
		at,
		p.NetworkID(ctx),
		limit,
	).Exec()

	return sqlcon.HandleError(err)
}
