package protocol

import (
	"errors"
	"testing"
)

func TestReplayWindow(t *testing.T) {
	var w ReplayWindow
	if !errors.Is(w.Accept(0), ErrReplayAttack) {
		t.Fatal("packet id 0 must be rejected")
	}
	if err := w.Accept(5); err != nil {
		t.Fatalf("first packet rejected: %v", err)
	}
	if !errors.Is(w.Accept(5), ErrReplayAttack) {
		t.Fatal("duplicate must be rejected")
	}
	if err := w.Accept(4); err != nil {
		t.Fatalf("in-window reorder rejected: %v", err)
	}
	if err := w.Accept(2); err != nil {
		t.Fatalf("in-window older packet rejected: %v", err)
	}
	if !errors.Is(w.Accept(4), ErrReplayAttack) {
		t.Fatal("duplicate reorder must be rejected")
	}

	var old ReplayWindow
	if err := old.Accept(100); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(old.Accept(36), ErrReplayAttack) {
		t.Fatal("packet exactly window-size behind must be rejected")
	}
	if err := old.Accept(37); err != nil {
		t.Fatalf("packet window-size-1 behind should be accepted: %v", err)
	}

	var seeded ReplayWindow
	seeded.SeedTop(0x42)
	if err := seeded.Accept(0x43); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(seeded.Accept(0x42), ErrReplayAttack) {
		t.Fatal("seeded duplicate must be rejected")
	}
	seeded.Reset()
	if seeded.Top() != 0 {
		t.Fatal("Reset must clear top")
	}
}
