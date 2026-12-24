package protocol

import (
	"errors"
	"testing"

	"github.com/soda92/openvpn-go/internal/model"
)

func TestSessionKeyEpochLifecycle(t *testing.T) {
	s := NewSession()
	if s.NegotiationState() != model.S_UNDEF {
		t.Fatalf("initial state = %v", s.NegotiationState())
	}
	if s.ActiveKeyID() != 0 {
		t.Fatalf("active key = %d", s.ActiveKeyID())
	}
	if id, err := s.NextDataPacketID(); err != nil || id != 1 {
		t.Fatalf("first data id = %d, %v", id, err)
	}
	if id, err := s.NextDataPacketID(); err != nil || id != 2 {
		t.Fatalf("second data id = %d, %v", id, err)
	}

	s.SetNegotiationState(model.S_GENERATED_KEYS)
	e, ok := s.Epoch(0)
	if !ok || e.State != KeyActive {
		t.Fatalf("epoch 0 = %+v, ok=%v", e, ok)
	}

	if err := s.BeginKeyExchange(1); err != nil {
		t.Fatal(err)
	}
	if s.NextKeyID() != 1 {
		t.Fatalf("next key id = %d", s.NextKeyID())
	}
	if err := s.ActivateKey(1); err != nil {
		t.Fatal(err)
	}
	if s.ActiveKeyID() != 1 {
		t.Fatalf("active key = %d", s.ActiveKeyID())
	}
	if e0, _ := s.Epoch(0); e0.State != KeyLameDuck {
		t.Fatalf("old epoch state = %v, want lame-duck", e0.State)
	}
	if e1, _ := s.Epoch(1); e1.State != KeyActive {
		t.Fatalf("new epoch state = %v, want active", e1.State)
	}
	if id, err := s.NextDataPacketID(); err != nil || id != 1 {
		t.Fatalf("new epoch first data id = %d, %v", id, err)
	}
	if err := s.ExpireKey(0); err != nil {
		t.Fatal(err)
	}
	if e0, _ := s.Epoch(0); e0.State != KeyExpired {
		t.Fatalf("expired epoch state = %v", e0.State)
	}
	if err := s.ExpireKey(1); err == nil {
		t.Fatal("expiring the active key must fail")
	}
	if err := s.ActivateKey(9); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("ActivateKey(9) error = %v", err)
	}
}

func TestSessionReplayWindowsArePerEpoch(t *testing.T) {
	s := NewSession()
	w0, ok := s.ReplayWindow(0)
	if !ok {
		t.Fatal("missing replay window for key 0")
	}
	if err := w0.Accept(1); err != nil {
		t.Fatal(err)
	}
	if err := w0.Accept(1); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("duplicate accepted: %v", err)
	}
	s.SetNegotiationState(model.S_GENERATED_KEYS)
	if err := s.BeginKeyExchange(1); err != nil {
		t.Fatal(err)
	}
	w1, ok := s.ReplayWindow(1)
	if !ok {
		t.Fatal("missing replay window for key 1")
	}
	if err := w1.Accept(1); err != nil {
		t.Fatalf("new epoch replay window shares state with old epoch: %v", err)
	}
	if err := s.ActivateKey(1); err != nil {
		t.Fatal(err)
	}
	s.ExpireLameDucks()
	if e0, _ := s.Epoch(0); e0.State != KeyExpired {
		t.Fatalf("lame-duck epoch not expired: %v", e0.State)
	}
	if w0.Top() != 0 {
		t.Fatalf("expired epoch replay window not reset: top=%d", w0.Top())
	}
}
