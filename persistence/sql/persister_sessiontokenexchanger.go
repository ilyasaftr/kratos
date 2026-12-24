// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/gofrs/uuid"
	"github.com/pkg/errors"

	"github.com/ilyasaftr/pop/v6"

	"github.com/ory/kratos/selfservice/sessiontokenexchange"
	"github.com/ory/x/dbal"
	"github.com/ory/x/otelx"
	"github.com/ory/x/sqlcon"
)

var _ sessiontokenexchange.Persister = new(Persister)

func updateLimitClause(conn *pop.Connection) string {
	// Not all databases support limiting in update clauses.
	switch conn.Dialect.Name() {
	case "sqlite3", dbal.DriverPostgreSQL, dbal.DriverYugabyteDB:
		return ""
	default:
		return "LIMIT 1"
	}
}

func (p *Persister) CreateSessionTokenExchanger(ctx context.Context, flowID uuid.UUID) (e *sessiontokenexchange.Exchanger, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.CreateSessionTokenExchanger")
	defer otelx.End(span, &err)

	id := uuid.Must(uuid.NewV4())
	codes := sessiontokenexchange.DeriveCodes(p.r.Config().SecretsSession(ctx)[0], id)
	e = &sessiontokenexchange.Exchanger{
		ID:               id,
		NID:              p.NetworkID(ctx),
		FlowID:           flowID,
		InitCode:         codes.InitCode,
		ReturnToCode:     codes.ReturnToCode,
		InitCodeHash:     sessiontokenexchange.HashCode(codes.InitCode),
		ReturnToCodeHash: sessiontokenexchange.HashCode(codes.ReturnToCode),
		ExpiresAt:        sql.NullTime{Time: time.Now().UTC().Add(sessiontokenexchange.PendingTTL), Valid: true},
	}

	return e, p.GetConnection(ctx).Create(e)
}

// GetExchangerFromCode redeems a code exactly once: the consume update only
// matches an unconsumed, unexpired code with a session attached, so expired
// or already-redeemed codes (including concurrent redemption attempts) are
// rejected.
func (p *Persister) GetExchangerFromCode(ctx context.Context, initCode string, returnToCode string) (e *sessiontokenexchange.Exchanger, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.GetExchangerFromCode")
	defer otelx.End(span, &err)

	conn := p.GetConnection(ctx)
	initCode = sessiontokenexchange.HashCode(initCode)
	returnToCode = sessiontokenexchange.HashCode(returnToCode)
	now := time.Now().UTC()
	//#nosec G201 -- TableName is static
	count, err := conn.RawQuery(fmt.Sprintf(
		`UPDATE %s SET consumed_at = ?, updated_at = ? WHERE nid = ? AND init_code = ? AND init_code <> '' AND return_to_code = ? AND return_to_code <> '' AND session_id IS NOT NULL AND consumed_at IS NULL AND expires_at > ? %s`,
		conn.Dialect.Quote(new(sessiontokenexchange.Exchanger).TableName()),
		updateLimitClause(conn),
	), now, now, p.NetworkID(ctx), initCode, returnToCode, now).ExecWithCount()
	if err != nil {
		return nil, sqlcon.HandleError(err)
	}
	if count == 0 {
		return nil, errors.WithStack(sqlcon.ErrNoRows())
	}

	e = new(sessiontokenexchange.Exchanger)
	if err = conn.Where(`
nid = ? AND
init_code = ? AND init_code <> '' AND
return_to_code = ? AND return_to_code <> '' AND
session_id IS NOT NULL`,
		p.NetworkID(ctx), initCode, returnToCode).First(e); err != nil {
		return nil, sqlcon.HandleError(err)
	}

	return e, nil
}

// GetExchangerFromCodeAllowPending looks up a code without consuming it, for
// reporting flow errors while no session exists yet. Expired or consumed
// codes are not returned.
func (p *Persister) GetExchangerFromCodeAllowPending(ctx context.Context, initCode string, returnToCode string) (e *sessiontokenexchange.Exchanger, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.GetExchangerFromCodeAllowPending")
	defer otelx.End(span, &err)

	e = new(sessiontokenexchange.Exchanger)
	conn := p.GetConnection(ctx)
	initCode = sessiontokenexchange.HashCode(initCode)
	returnToCode = sessiontokenexchange.HashCode(returnToCode)
	if err = conn.Where(`
nid = ? AND
init_code = ? AND init_code <> '' AND
return_to_code = ? AND return_to_code <> '' AND
consumed_at IS NULL AND
expires_at > ?`,
		p.NetworkID(ctx), initCode, returnToCode, time.Now().UTC()).First(e); err != nil {
		return nil, sqlcon.HandleError(err)
	}

	return e, nil
}

// UpdateSessionOnExchanger attaches the session and shortens the code's
// remaining lifetime to the redemption window. It refuses expired or
// consumed codes and never rebinds a code to a different session; repeating
// the call with the same session is a no-op that does not extend the window.
func (p *Persister) UpdateSessionOnExchanger(ctx context.Context, flowID uuid.UUID, sessionID uuid.UUID) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.UpdateSessionOnExchanger")
	defer otelx.End(span, &err)

	conn := p.GetConnection(ctx)
	now := time.Now().UTC()
	//#nosec G201 -- TableName is static
	// expires_at is assigned before session_id because MySQL evaluates SET
	// assignments left to right: the CASE must see the previous session_id.
	query := fmt.Sprintf("UPDATE %s SET expires_at = CASE WHEN session_id IS NULL THEN ? ELSE expires_at END, session_id = ?, updated_at = ? WHERE flow_id = ? AND nid = ? AND consumed_at IS NULL AND expires_at > ? AND (session_id IS NULL OR session_id = ?) %s",
		conn.Dialect.Quote(new(sessiontokenexchange.Exchanger).TableName()),
		updateLimitClause(conn),
	)

	count, err := conn.RawQuery(query, now.Add(sessiontokenexchange.RedemptionTTL), sessionID, now, flowID, p.NetworkID(ctx), now, sessionID).ExecWithCount()
	if err != nil {
		return sqlcon.HandleError(err)
	}
	if count == 0 {
		// No exchanger for this flow is not an error (callers probe with
		// CodeForFlow first); an existing but expired, consumed, or
		// differently-bound code is.
		var existing sessiontokenexchange.Exchanger
		if err := conn.Where("flow_id = ? AND nid = ?", flowID, p.NetworkID(ctx)).First(&existing); err != nil {
			if errors.Is(sqlcon.HandleError(err), sqlcon.ErrNoRows()) {
				return nil
			}
			return sqlcon.HandleError(err)
		}
		// MySQL reports zero affected rows for a no-change update, so an
		// idempotent repeat with the same session can land here.
		if !existing.ConsumedAt.Valid && existing.ExpiresAt.Valid && existing.ExpiresAt.Time.After(now) &&
			existing.SessionID.Valid && existing.SessionID.UUID == sessionID {
			return nil
		}
		return errors.WithStack(sqlcon.ErrNoRows())
	}
	return nil
}

func (p *Persister) CodeForFlow(ctx context.Context, flowID uuid.UUID) (codes *sessiontokenexchange.Codes, found bool, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.CodeForFlow")
	defer otelx.End(span, &err)

	var e sessiontokenexchange.Exchanger
	switch err = sqlcon.HandleError(p.GetConnection(ctx).
		Where("flow_id = ? AND nid = ? AND init_code <> '' and return_to_code <> '' AND consumed_at IS NULL AND expires_at > ?", flowID, p.NetworkID(ctx), time.Now().UTC()).
		First(&e)); {
	case err == nil:
		codes := sessiontokenexchange.DeriveCodes(p.r.Config().SecretsSession(ctx)[0], e.ID)
		if sessiontokenexchange.HashCode(codes.InitCode) != e.InitCodeHash ||
			sessiontokenexchange.HashCode(codes.ReturnToCode) != e.ReturnToCodeHash {
			// Secret rotated since creation: codes are no longer derivable.
			return nil, false, nil
		}
		return &codes, true, nil
	case errors.Is(err, sqlcon.ErrNoRows()):
		return nil, false, nil
	default:
		return nil, false, err
	}
}

func (p *Persister) MoveToNewFlow(ctx context.Context, oldFlow, newFlow uuid.UUID) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.MoveToNewFlow")
	defer otelx.End(span, &err)

	conn := p.GetConnection(ctx)
	//#nosec G201 -- TableName is static
	query := fmt.Sprintf("UPDATE %s SET flow_id = ? WHERE flow_id = ? AND nid = ? AND consumed_at IS NULL AND expires_at > ? %s",
		conn.Dialect.Quote(new(sessiontokenexchange.Exchanger).TableName()),
		updateLimitClause(conn),
	)

	return sqlcon.HandleError(conn.RawQuery(query, newFlow, oldFlow, p.NetworkID(ctx), time.Now().UTC()).Exec())
}

func (p *Persister) DeleteExpiredExchangers(ctx context.Context, at time.Time, limit int) error {
	conn := p.GetConnection(ctx)

	//#nosec G201 -- TableName is static
	err := conn.RawQuery(fmt.Sprintf(
		"DELETE FROM %[1]s WHERE id in (SELECT id FROM (SELECT id FROM %[1]s c WHERE (expires_at <= ? OR (expires_at IS NULL AND created_at <= ?)) and nid = ? ORDER BY created_at ASC LIMIT ?) AS s)",
		sessiontokenexchange.Exchanger{}.TableName(),
	),
		at,
		at.Add(-sessiontokenexchange.PendingTTL),
		p.NetworkID(ctx),
		limit,
	).Exec()

	return sqlcon.HandleError(err)
}
