// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"context"
	"sync"
	"time"

	"github.com/pkg/errors"
)

// ErrHashingBusy is returned when the hashing memory budget stays
// exhausted for the whole wait window (upstream v26.4.24: 5s wait, then
// the request is rejected instead of queueing unbounded hashing work).
var ErrHashingBusy = errors.New("password hashing capacity exhausted, retry later")

// hashMemoryUnit is the accounting unit charged per hashing operation.
// PBKDF2-HMAC-SHA-512 itself allocates little; the unit bounds concurrent
// hashing operations (and thus CPU) under hashers.memory_limit. At the
// 256 MiB default this allows 16 concurrent operations.
const hashMemoryUnit int64 = 16 << 20

const hashWaitTimeout = 5 * time.Second

type memoryLimiter struct {
	mu      sync.Mutex
	cond    *sync.Cond
	limit   int64
	inUse   int64
	waiters int
}

var limiter = func() *memoryLimiter {
	l := &memoryLimiter{limit: 256 << 20}
	l.cond = sync.NewCond(&l.mu)
	return l
}()

// SetMemoryLimit configures hashers.memory_limit in bytes. 0 disables.
// Called from the registry when the hasher is constructed.
func SetMemoryLimit(bytes int64) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.limit = bytes
	limiter.cond.Broadcast()
}

func acquireHashSlot(ctx context.Context) (release func(), err error) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.limit <= 0 {
		return func() {}, nil
	}
	deadline := time.Now().Add(hashWaitTimeout)
	for limiter.inUse+hashMemoryUnit > limiter.limit {
		remaining := time.Until(deadline)
		if remaining <= 0 || ctx.Err() != nil {
			return nil, errors.WithStack(ErrHashingBusy)
		}
		timer := time.AfterFunc(min(remaining, 100*time.Millisecond), func() {
			limiter.mu.Lock()
			limiter.cond.Broadcast()
			limiter.mu.Unlock()
		})
		limiter.waiters++
		limiter.cond.Wait()
		limiter.waiters--
		timer.Stop()
	}
	limiter.inUse += hashMemoryUnit
	return func() {
		limiter.mu.Lock()
		limiter.inUse -= hashMemoryUnit
		limiter.cond.Broadcast()
		limiter.mu.Unlock()
	}, nil
}
