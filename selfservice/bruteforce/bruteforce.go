// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package bruteforce implements login brute-force throttling compatible with
// the upstream configuration shape
// selfservice.flows.login.brute_force_protection (v26.4.6 identifier/IP,
// v26.4.31 second_factor).
//
// Semantics, matching upstream where published:
//   - Independent counters per submitted identifier and per client IP for
//     first-factor sign-in, and one shared per-identity counter for
//     second-factor (TOTP + lookup secret) attempts.
//   - max_failures failures inside the window are tolerated; after that a
//     delay starts at exponential_backoff.initial and doubles after every
//     further failure, capped at exponential_backoff.max. There is no
//     account lockout: the delay is the only consequence, so an attacker
//     cannot permanently lock a victim out.
//   - The window is anchored at the first failure; a delay extends the
//     counter's life to the end of the delay. A successful sign-in does not
//     reset the counter, the window does.
//
// Klawu divergences from upstream, documented for the Q1 2027 rebase:
//   - Upstream publishes no defaults and requires explicit configuration.
//     Klawu ships secure defaults (the Ory Console starting values) so the
//     protection is on unless explicitly disabled; see driver/config.
//   - Counters are in-memory per process. Klawu runs a single Kratos
//     instance in dev; a multi-instance deployment would need a shared
//     store. Restarting Kratos resets counters.
//   - identifier_first identification submissions are not counted; the
//     credential verification steps (password, code) are.
package bruteforce

import (
	"crypto/sha512"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// GroupConfig is one throttle group (identifier, ip or second_factor).
type GroupConfig struct {
	MaxFailures int
	Window      time.Duration
	Initial     time.Duration
	Max         time.Duration
}

// Valid reports whether the group is completely and sanely configured.
// Incomplete groups are not throttled, matching upstream group optionality.
func (g *GroupConfig) Valid() bool {
	return g != nil && g.MaxFailures >= 1 && g.Window > 0 && g.Initial > 0 && g.Max >= g.Initial
}

// Config is the parsed brute_force_protection configuration.
type Config struct {
	Enabled      bool
	Identifier   *GroupConfig
	IP           *GroupConfig
	SecondFactor *GroupConfig
}

type entry struct {
	failures     int
	windowStart  time.Time
	expiresAt    time.Time
	blockedUntil time.Time
}

// maxEntries bounds memory under identifier-spraying. When full and no
// expired entries can be evicted, new keys are not tracked (existing keys
// stay throttled); the IP counter still bounds a single source.
const maxEntries = 100_000

// Protector holds the throttle counters. Safe for concurrent use.
type Protector struct {
	mu      sync.Mutex
	entries map[string]*entry
	now     func() time.Time
}

func NewProtector() *Protector {
	return &Protector{entries: make(map[string]*entry), now: time.Now}
}

// Provider is implemented by the driver registry.
type Provider interface {
	BruteForceProtector() *Protector
}

func key(kind, value string) string {
	sum := sha512.Sum512([]byte(kind + "\x00" + value))
	return kind + ":" + hex.EncodeToString(sum[:])
}

// Check returns the remaining delay for the given counter, or 0 if the
// attempt may proceed.
func (p *Protector) Check(kind, value string, group *GroupConfig) time.Duration {
	if p == nil || !group.Valid() || value == "" {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[key(kind, value)]
	if !ok {
		return 0
	}
	now := p.now()
	if now.After(e.expiresAt) && now.After(e.blockedUntil) {
		delete(p.entries, key(kind, value))
		return 0
	}
	if now.Before(e.blockedUntil) {
		return e.blockedUntil.Sub(now)
	}
	return 0
}

// RecordFailure counts one failed attempt and arms the delay once the
// tolerated failures are exceeded.
func (p *Protector) RecordFailure(kind, value string, group *GroupConfig) {
	if p == nil || !group.Valid() || value == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	k := key(kind, value)
	e, ok := p.entries[k]
	if ok && now.After(e.expiresAt) && now.After(e.blockedUntil) {
		delete(p.entries, k)
		ok = false
	}
	if !ok {
		if len(p.entries) >= maxEntries {
			p.evictExpired(now)
			if len(p.entries) >= maxEntries {
				return
			}
		}
		e = &entry{windowStart: now, expiresAt: now.Add(group.Window)}
		p.entries[k] = e
	}
	e.failures++
	if e.failures > group.MaxFailures {
		delay := group.Initial
		for i := 0; i < e.failures-group.MaxFailures-1 && delay < group.Max; i++ {
			delay *= 2
		}
		if delay > group.Max {
			delay = group.Max
		}
		e.blockedUntil = now.Add(delay)
		if e.blockedUntil.After(e.expiresAt) {
			e.expiresAt = e.blockedUntil
		}
	}
}

func (p *Protector) evictExpired(now time.Time) {
	for k, e := range p.entries {
		if now.After(e.expiresAt) && now.After(e.blockedUntil) {
			delete(p.entries, k)
		}
	}
}

// ClientIP extracts the client IP using the upstream header precedence.
// The reverse proxy (Envoy) must strip/replace these headers from the
// accepted connection; otherwise clients can spoof their IP counter key.
func ClientIP(r *http.Request) string {
	for _, h := range []string{"True-Client-IP", "Cf-Connecting-IP", "X-Real-IP"} {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			if ip := net.ParseIP(v); ip != nil {
				return ip.String()
			}
		}
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		first := strings.TrimSpace(strings.Split(v, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// CheckFirstFactor returns the longest remaining delay across the
// identifier and IP counters.
func (p *Protector) CheckFirstFactor(cfg Config, identifier, ip string) time.Duration {
	if !cfg.Enabled {
		return 0
	}
	d := p.Check("identifier", identifier, cfg.Identifier)
	if ipDelay := p.Check("ip", ip, cfg.IP); ipDelay > d {
		d = ipDelay
	}
	return d
}

// RecordFirstFactorFailure counts a failed first-factor attempt against
// both the identifier and IP counters.
func (p *Protector) RecordFirstFactorFailure(cfg Config, identifier, ip string) {
	if !cfg.Enabled {
		return
	}
	p.RecordFailure("identifier", identifier, cfg.Identifier)
	p.RecordFailure("ip", ip, cfg.IP)
}

// CheckSecondFactor returns the remaining second-factor delay for an identity.
func (p *Protector) CheckSecondFactor(cfg Config, identityID string) time.Duration {
	if !cfg.Enabled {
		return 0
	}
	return p.Check("second_factor", identityID, cfg.SecondFactor)
}

// RecordSecondFactorFailure counts a failed TOTP or lookup-secret attempt
// against the shared per-identity counter.
func (p *Protector) RecordSecondFactorFailure(cfg Config, identityID string) {
	if !cfg.Enabled {
		return
	}
	p.RecordFailure("second_factor", identityID, cfg.SecondFactor)
}
