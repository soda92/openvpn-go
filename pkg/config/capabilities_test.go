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

func TestProfileOptionsStringMatchesOpenVPNCLegacyFields(t *testing.T) {
	opts, err := getOptionsFromLines([]string{
		"proto udp",
		"data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC",
		"data-ciphers-fallback AES-256-CBC",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Provider-derived defaults + tls-auth presence.
	opts.Cipher = "AES-256-GCM"
	opts.Auth = "SHA1"
	opts.LinkMTU = 1557
	opts.TLSKeyDirection = 1
	opts.TLSKey = []byte{1}
	want := "V4,dev-type tun,link-mtu 1557,tun-mtu 1500,proto UDPv4,keydir 1,cipher AES-256-CBC,auth SHA1,keysize 256,tls-auth,key-method 2,tls-client"
	if got := opts.ServerOptionsString(); got != want {
		t.Fatalf("ServerOptionsString() = %q, want %q", got, want)
	}
	if len(opts.DataCiphers) != 3 || opts.DataCiphers[0] != "AES-256-GCM" {
		t.Fatalf("DataCiphers = %v", opts.DataCiphers)
	}
	if opts.FallbackCipher != "AES-256-CBC" {
		t.Fatalf("FallbackCipher = %q", opts.FallbackCipher)
	}
}
