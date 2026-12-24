// Package protocol holds protocol-level value types shared by the OpenVPN
// client layers and its providers: typed session errors, capability
// negotiation, server control commands, and the data-channel replay window.
package protocol

import (
	"errors"
	"fmt"
)

var (
	// ErrAuthFailed is wrapped by errors caused by AUTH_FAILED.
	ErrAuthFailed = errors.New("authentication failed")
	// ErrServerRestart is wrapped when the server requests a reconnect.
	ErrServerRestart = errors.New("server requested reconnect")
	// ErrServerHalt is wrapped when the server pushes HALT.
	ErrServerHalt = errors.New("server pushed halt")
	// ErrControlClosed is wrapped when the TLS control channel closes unexpectedly.
	ErrControlClosed = errors.New("control channel closed")
	// ErrHandshake is wrapped for handshake failures.
	ErrHandshake = errors.New("handshake")
	// ErrConfig is wrapped for configuration errors.
	ErrConfig = errors.New("config")
)

// Error carries a protocol error kind while preserving the human-readable
// reason and underlying cause. It supports errors.Is/errors.As so callers do
// not need to match log strings.
type Error struct {
	Kind   error
	Reason string
	Cause  error
}

func (e *Error) Error() string {
	switch {
	case e.Reason != "" && e.Cause != nil:
		return fmt.Sprintf("%v: %s: %v", e.Kind, e.Reason, e.Cause)
	case e.Reason != "":
		return fmt.Sprintf("%v: %s", e.Kind, e.Reason)
	case e.Cause != nil:
		return fmt.Sprintf("%v: %v", e.Kind, e.Cause)
	default:
		return e.Kind.Error()
	}
}

// Unwrap exposes both the error kind sentinel and the underlying cause.
func (e *Error) Unwrap() []error {
	errs := []error{e.Kind}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	return errs
}

func newKindError(kind error, reason string, cause error) error {
	return &Error{Kind: kind, Reason: reason, Cause: cause}
}

func NewAuthFailedError(reason string) error    { return newKindError(ErrAuthFailed, reason, nil) }
func NewServerRestartError(reason string) error { return newKindError(ErrServerRestart, reason, nil) }
func NewServerHaltError(reason string) error    { return newKindError(ErrServerHalt, reason, nil) }
func NewControlClosedError(cause error) error   { return newKindError(ErrControlClosed, "", cause) }
func NewHandshakeError(cause error) error       { return newKindError(ErrHandshake, "", cause) }
func NewConfigError(cause error) error          { return newKindError(ErrConfig, "", cause) }

// IsPermanent reports whether the provider should stop retrying instead of
// scheduling another reconnect.
func IsPermanent(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrAuthFailed) ||
		errors.Is(err, ErrServerHalt) ||
		errors.Is(err, ErrConfig)
}
