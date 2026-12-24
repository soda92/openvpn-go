// Package protocol contains the pure session state machine and key-epoch
// lifecycle. It deliberately has no goroutines or channels so negotiation,
// key rotation and replay state can be tested deterministically.
package protocol

import (
	"errors"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/soda92/openvpn-go/internal/model"
	pubprotocol "github.com/soda92/openvpn-go/pkg/protocol"
)

var (
	// ErrExpiredKey is returned when a key epoch or packet-id counter is exhausted.
	ErrExpiredKey = errors.New("expired key")
	// ErrUnknownKeyID is returned for an epoch that has not been negotiated.
	ErrUnknownKeyID = errors.New("unknown key id")
	// ErrReplayAttack is re-exported for session-level tests and callers.
	ErrReplayAttack = pubprotocol.ErrReplayAttack
)

// KeyState is the lifecycle state of one data-channel key epoch.
type KeyState int

const (
	KeyEmpty KeyState = iota
	KeyNegotiating
	KeyActive
	KeyLameDuck
	KeyExpired
)

func (s KeyState) String() string {
	switch s {
	case KeyEmpty:
		return "empty"
	case KeyNegotiating:
		return "negotiating"
	case KeyActive:
		return "active"
	case KeyLameDuck:
		return "lame-duck"
	case KeyExpired:
		return "expired"
	default:
		return "unknown"
	}
}

// KeyEpoch is metadata for one key-id slot (0..7). Future renegotiation can
// keep an old epoch in lame-duck while a newly negotiated epoch becomes active.
type KeyEpoch struct {
	KeyID     uint8
	State     KeyState
	CreatedAt time.Time
	ExpiresAt time.Time
}

type epochState struct {
	meta       KeyEpoch
	nextDataID uint32
	replay     *pubprotocol.ReplayWindow
}

// Session owns negotiation state, key-ID epochs and per-epoch replay windows.
type Session struct {
	mu          sync.Mutex
	negState    model.NegotiationState
	epochs      map[uint8]*epochState
	activeKeyID uint8
	nextKeyID   uint8
	now         func() time.Time
}

// NewSession constructs a session with key-id 0 in the negotiating state.
func NewSession() *Session {
	s := &Session{
		negState: model.S_UNDEF,
		epochs:   make(map[uint8]*epochState),
		now:      time.Now,
	}
	s.ensureEpochLocked(0, KeyNegotiating)
	return s
}

func (s *Session) ensureEpochLocked(keyID uint8, state KeyState) *epochState {
	if e, ok := s.epochs[keyID]; ok {
		return e
	}
	e := &epochState{
		meta: KeyEpoch{
			KeyID:     keyID,
			State:     state,
			CreatedAt: s.now(),
		},
		nextDataID: 1, // OpenVPN C starts data packet-id at 1
		replay:     &pubprotocol.ReplayWindow{},
	}
	s.epochs[keyID] = e
	return e
}

// NegotiationState returns the current handshake state.
func (s *Session) NegotiationState() model.NegotiationState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.negState
}

// SetNegotiationState updates the handshake state and activates the current
// key epoch when keys become generated.
func (s *Session) SetNegotiationState(state model.NegotiationState) model.NegotiationState {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.negState
	s.negState = state
	if state == model.S_GENERATED_KEYS {
		s.activateKeyLocked(s.activeKeyID)
	}
	return prev
}

// ActiveKeyID returns the key-id used for outgoing packets.
func (s *Session) ActiveKeyID() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeKeyID
}

// NextKeyID returns the key-id reserved for the next key exchange.
func (s *Session) NextKeyID() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextKeyID
}

// BeginKeyExchange prepares a new key-id epoch for negotiation without
// disturbing the currently active key.
func (s *Session) BeginKeyExchange(keyID uint8) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if keyID > 7 {
		return pubprotocol.NewConfigError(errors.New("key id must be within 0..7"))
	}
	e := s.ensureEpochLocked(keyID, KeyNegotiating)
	if e.meta.State == KeyExpired || e.meta.State == KeyEmpty {
		e.meta.State = KeyNegotiating
		e.meta.CreatedAt = s.now()
	}
	s.nextKeyID = keyID
	return nil
}

// ActivateKey promotes keyID to active and marks the previous active epoch as
// lame-duck so it can still decrypt in-flight packets.
func (s *Session) ActivateKey(keyID uint8) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.epochs[keyID]
	if !ok {
		return ErrUnknownKeyID
	}
	if e.meta.State == KeyExpired {
		return ErrExpiredKey
	}
	s.activateKeyLocked(keyID)
	return nil
}

func (s *Session) activateKeyLocked(keyID uint8) {
	e := s.ensureEpochLocked(keyID, KeyActive)
	if s.activeKeyID != keyID {
		if old, ok := s.epochs[s.activeKeyID]; ok && old.meta.State == KeyActive {
			old.meta.State = KeyLameDuck
		}
	}
	e.meta.State = KeyActive
	s.activeKeyID = keyID
	if s.nextKeyID == keyID {
		s.nextKeyID = (keyID + 1) & 0x07
	}
}

// ExpireKey marks one epoch expired and clears its replay window.
func (s *Session) ExpireKey(keyID uint8) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.epochs[keyID]
	if !ok {
		return ErrUnknownKeyID
	}
	if keyID == s.activeKeyID {
		return pubprotocol.NewConfigError(errors.New("cannot expire the active key"))
	}
	e.meta.State = KeyExpired
	e.meta.ExpiresAt = s.now()
	e.replay.Reset()
	return nil
}

// ExpireLameDucks expires every epoch that is only retained for decrypting
// in-flight packets (KeyLameDuck). Negotiating/active epochs are untouched.
func (s *Session) ExpireLameDucks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for keyID, e := range s.epochs {
		if keyID == s.activeKeyID || e.meta.State != KeyLameDuck {
			continue
		}
		e.meta.State = KeyExpired
		e.meta.ExpiresAt = s.now()
		e.replay.Reset()
	}
}

// Epoch returns a copy of the epoch metadata for keyID.
func (s *Session) Epoch(keyID uint8) (KeyEpoch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.epochs[keyID]
	if !ok {
		return KeyEpoch{}, false
	}
	return e.meta, true
}

// Epochs returns all known epochs ordered by key ID.
func (s *Session) Epochs() []KeyEpoch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]KeyEpoch, 0, len(s.epochs))
	for _, e := range s.epochs {
		out = append(out, e.meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out
}

// ReplayWindow returns the per-epoch replay window for keyID.
func (s *Session) ReplayWindow(keyID uint8) (*pubprotocol.ReplayWindow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.epochs[keyID]
	if !ok {
		return nil, false
	}
	return e.replay, true
}

// NextDataPacketID allocates the next outgoing data packet ID for the active
// key epoch. It keeps OpenVPN's starting value of 1 and refuses to wrap.
func (s *Session) NextDataPacketID() (model.PacketID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.ensureEpochLocked(s.activeKeyID, KeyActive)
	if e.nextDataID == math.MaxUint32 {
		return 0, ErrExpiredKey
	}
	id := e.nextDataID
	e.nextDataID++
	return model.PacketID(id), nil
}
