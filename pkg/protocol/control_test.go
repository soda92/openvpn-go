package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestParseControlCommand(t *testing.T) {
	cases := []struct {
		raw    string
		kind   ControlKind
		name   string
		reason string
	}{
		{"AUTH_FAILED", ControlAuthFailed, "AUTH_FAILED", ""},
		{"AUTH_FAILED,invalid login", ControlAuthFailed, "AUTH_FAILED", "invalid login"},
		{"RESTART", ControlRestart, "RESTART", ""},
		{"RESTART,[N]", ControlRestart, "RESTART", "[N]"},
		{"HALT", ControlHalt, "HALT", ""},
		{"EXIT", ControlExit, "EXIT", ""},
		{"PUSH_REPLY,route 10.0.0.0 255.0.0.0", ControlPushReply, "PUSH_REPLY", ""},
		{"PUSH_UPDATE route 10.0.0.0 255.0.0.0", ControlPushUpdate, "PUSH_UPDATE", ""},
		{"PUSH_REMOVE route 10.0.0.0", ControlPushRemove, "PUSH_REMOVE", ""},
		{"INFO,hello", ControlInfo, "INFO", "hello"},
		{"INFO_PRE,hello", ControlInfoPre, "INFO_PRE", "hello"},
		{"AUTH_PENDING,timeout 10", ControlAuthPending, "AUTH_PENDING", "timeout 10"},
		{"CR_RESPONSE,abc", ControlCRResponse, "CR_RESPONSE", "abc"},
		{"SOMETHING_ELSE", ControlUnknown, "SOMETHING_ELSE", ""},
	}
	for _, tc := range cases {
		got := ParseControlCommand(tc.raw)
		if got.Kind != tc.kind || got.Name != tc.name || got.Reason != tc.reason {
			t.Errorf("ParseControlCommand(%q) = %+v, want kind=%v name=%q reason=%q",
				tc.raw, got, tc.kind, tc.name, tc.reason)
		}
	}
}

func TestControlDispatcher(t *testing.T) {
	d := NewControlDispatcher()
	got := ""
	d.Register(ControlInfo, func(cmd ControlCommand) error {
		got = "info:" + cmd.Reason
		return nil
	})
	d.Register(ControlAuthFailed, func(cmd ControlCommand) error {
		return NewAuthFailedError(cmd.Raw)
	})
	d.RegisterFallback(func(cmd ControlCommand) error {
		got = "fallback:" + cmd.Name
		return nil
	})

	if err := d.Dispatch(ParseControlCommand("INFO,hello")); err != nil {
		t.Fatal(err)
	}
	if got != "info:hello" {
		t.Fatalf("handler result = %q", got)
	}
	err := d.Dispatch(ParseControlCommand("AUTH_FAILED,nope"))
	if !errors.Is(err, ErrAuthFailed) || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("auth error = %v", err)
	}
	if err := d.Dispatch(ParseControlCommand("WHATEVER")); err != nil {
		t.Fatal(err)
	}
	if got != "fallback:WHATEVER" {
		t.Fatalf("fallback result = %q", got)
	}
}
