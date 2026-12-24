// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package bruteforce

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func testProtector(now *time.Time) *Protector {
	p := NewProtector()
	p.now = func() time.Time { return *now }
	return p
}

func TestThrottleDelayCurveAndCap(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p := testProtector(&now)
	g := &GroupConfig{MaxFailures: 3, Window: 5 * time.Minute, Initial: time.Second, Max: 4 * time.Second}

	for i := 0; i < 3; i++ {
		p.RecordFailure("identifier", "a@example.com", g)
		assert.Zero(t, p.Check("identifier", "a@example.com", g), "tolerated failure %d", i+1)
	}
	p.RecordFailure("identifier", "a@example.com", g)
	assert.Equal(t, time.Second, p.Check("identifier", "a@example.com", g))

	now = now.Add(time.Second)
	assert.Zero(t, p.Check("identifier", "a@example.com", g))
	p.RecordFailure("identifier", "a@example.com", g)
	assert.Equal(t, 2*time.Second, p.Check("identifier", "a@example.com", g))

	now = now.Add(2 * time.Second)
	p.RecordFailure("identifier", "a@example.com", g)
	assert.Equal(t, 4*time.Second, p.Check("identifier", "a@example.com", g), "capped")

	now = now.Add(4 * time.Second)
	p.RecordFailure("identifier", "a@example.com", g)
	assert.Equal(t, 4*time.Second, p.Check("identifier", "a@example.com", g), "stays capped, no lockout escalation")
}

func TestThrottleWindowExpiryResets(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p := testProtector(&now)
	g := &GroupConfig{MaxFailures: 1, Window: time.Minute, Initial: time.Second, Max: time.Minute}

	p.RecordFailure("ip", "203.0.113.1", g)
	p.RecordFailure("ip", "203.0.113.1", g)
	assert.NotZero(t, p.Check("ip", "203.0.113.1", g))

	now = now.Add(2 * time.Minute)
	assert.Zero(t, p.Check("ip", "203.0.113.1", g))
	p.RecordFailure("ip", "203.0.113.1", g)
	assert.Zero(t, p.Check("ip", "203.0.113.1", g), "fresh window tolerates again")
}

func TestThrottleKeyIsolation(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p := testProtector(&now)
	g := &GroupConfig{MaxFailures: 1, Window: time.Minute, Initial: time.Second, Max: time.Minute}

	p.RecordFailure("identifier", "a@example.com", g)
	p.RecordFailure("identifier", "a@example.com", g)
	assert.NotZero(t, p.Check("identifier", "a@example.com", g))
	assert.Zero(t, p.Check("identifier", "b@example.com", g))
	assert.Zero(t, p.Check("ip", "a@example.com", g), "kinds are independent")
	// Unknown identifiers throttle identically to known ones: the counter
	// is keyed by the submitted string, never by identity existence.
	assert.Zero(t, p.Check("second_factor", "a@example.com", g))
}

func TestThrottleInvalidGroupDisabled(t *testing.T) {
	p := NewProtector()
	for _, g := range []*GroupConfig{nil, {}, {MaxFailures: 0, Window: time.Minute, Initial: time.Second, Max: time.Second}, {MaxFailures: 1, Window: time.Minute, Initial: 2 * time.Second, Max: time.Second}} {
		p.RecordFailure("identifier", "a@example.com", g)
		assert.Zero(t, p.Check("identifier", "a@example.com", g))
	}
}

func TestClientIPPrecedence(t *testing.T) {
	r, _ := http.NewRequest(http.MethodPost, "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	assert.Equal(t, "192.0.2.1", ClientIP(r))

	r.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	assert.Equal(t, "203.0.113.9", ClientIP(r))

	r.Header.Set("X-Real-IP", "203.0.113.10")
	assert.Equal(t, "203.0.113.10", ClientIP(r))

	r.Header.Set("Cf-Connecting-IP", "not-an-ip")
	assert.Equal(t, "203.0.113.10", ClientIP(r), "invalid header falls through")

	r.Header.Set("True-Client-IP", "203.0.113.11")
	assert.Equal(t, "203.0.113.11", ClientIP(r))
}
