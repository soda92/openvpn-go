package protocol

import (
	"errors"
	"sync"
)

// ErrReplayAttack is returned for duplicate, expired or zero packet IDs.
var ErrReplayAttack = errors.New("replay attack")

// ReplayWindowSize matches OpenVPN's default UDP replay-window (64 packets).
const ReplayWindowSize = 64

// ReplayWindow implements OpenVPN's sliding receive packet-id window. It is
// key-epoch state: reset it whenever a new data-channel key becomes active.
type ReplayWindow struct {
	mu          sync.Mutex
	top         uint32
	bits        uint64
	initialized bool
}

// Accept validates a received data-channel packet ID and updates the window.
// It must only be called after authentication and decryption succeeded.
func (r *ReplayWindow) Accept(id uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if id == 0 {
		return ErrReplayAttack
	}
	if !r.initialized {
		r.top = id
		r.bits = 1
		r.initialized = true
		return nil
	}
	if id > r.top {
		advance := uint64(id - r.top)
		if advance >= ReplayWindowSize {
			r.bits = 1
		} else {
			r.bits = (r.bits << advance) | 1
		}
		r.top = id
		return nil
	}
	diff := uint64(r.top - id)
	if diff >= ReplayWindowSize {
		return ErrReplayAttack
	}
	bit := uint64(1) << diff
	if r.bits&bit != 0 {
		return ErrReplayAttack
	}
	r.bits |= bit
	return nil
}

// Reset clears the window for a new key epoch.
func (r *ReplayWindow) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.top = 0
	r.bits = 0
	r.initialized = false
}

// Top returns the highest accepted packet ID.
func (r *ReplayWindow) Top() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.top
}

// SeedTop initializes the window as if id was the highest previously seen
// packet. It exists for state restoration and tests.
func (r *ReplayWindow) SeedTop(id uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.top = id
	r.bits = 0
	r.initialized = false
	if id != 0 {
		r.bits = 1
		r.initialized = true
	}
}
