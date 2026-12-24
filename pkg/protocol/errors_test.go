package protocol

import (
	"errors"
	"testing"
)

func TestProtocolErrors(t *testing.T) {
	auth := NewAuthFailedError("AUTH_FAILED")
	if !errors.Is(auth, ErrAuthFailed) {
		t.Fatal("auth error does not wrap ErrAuthFailed")
	}
	if !IsPermanent(auth) {
		t.Fatal("auth failure must be permanent")
	}
	if !IsPermanent(NewServerHaltError("HALT")) {
		t.Fatal("HALT must be permanent")
	}
	if IsPermanent(NewServerRestartError("RESTART")) {
		t.Fatal("RESTART must not be permanent")
	}
	cause := errors.New("udp closed")
	closed := NewControlClosedError(cause)
	if !errors.Is(closed, ErrControlClosed) || !errors.Is(closed, cause) {
		t.Fatal("control closed error must wrap kind and cause")
	}
}
