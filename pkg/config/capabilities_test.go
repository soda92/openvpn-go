package config

import (
	"testing"

	"github.com/soda92/openvpn-go/pkg/protocol"
)

func TestCapabilitiesConfig(t *testing.T) {
	if got := NewConfig().Capabilities(); got != protocol.DefaultCapabilities() {
		t.Fatalf("default capabilities = %+v", got)
	}
	caps := protocol.DefaultCapabilities()
	caps.RequestPush = true
	c := NewConfig(WithCapabilities(caps))
	if got := c.Capabilities(); got != caps {
		t.Fatalf("configured capabilities = %+v, want %+v", got, caps)
	}
}

func TestParseNegotiationOptions(t *testing.T) {
	opts, err := getOptionsFromLines([]string{
		"reneg-sec 0",
		"explicit-exit-notify 2",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if opts.RenegSec != 0 {
		t.Fatalf("RenegSec = %d, want 0", opts.RenegSec)
	}
	if opts.ExplicitExitNotify != 2 {
		t.Fatalf("ExplicitExitNotify = %d, want 2", opts.ExplicitExitNotify)
	}
	opts, err = getOptionsFromLines([]string{"explicit-exit-notify"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if opts.ExplicitExitNotify != 1 {
		t.Fatalf("ExplicitExitNotify default = %d, want 1", opts.ExplicitExitNotify)
	}
}
