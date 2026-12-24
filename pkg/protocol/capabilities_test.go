package protocol

import "testing"

func TestCapabilitiesDefaultPeerInfo(t *testing.T) {
	c := DefaultCapabilities()
	if got := c.IVProto(); got != IVProtoDataV2|IVProtoRequestPush {
		t.Fatalf("default IVProto = %d, want %d", got, IVProtoDataV2|IVProtoRequestPush)
	}
	c = Capabilities{
		DataV2:       true,
		RequestPush:  true,
		Platform:     "linux",
		TCPNonLinear: true,
		MTU:          1600,
		NCP:          true,
		Ciphers:      "AES-256-GCM:AES-128-GCM:AES-256-CBC",
	}
	want := "IV_VER=2.7.10\nIV_PLAT=linux\nIV_TCPNL=1\nIV_MTU=1600\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:AES-256-CBC\nIV_PROTO=6\n"
	if got := c.PeerInfo("2.7.10"); got != want {
		t.Fatalf("PeerInfo = %q, want %q", got, want)
	}
}

func TestCapabilitiesIVProtoBits(t *testing.T) {
	c := Capabilities{
		DataV2: true, RequestPush: true, TLSKeyExport: true,
		AuthPendingKW: true, NCPP2P: true, DNSOption: true,
		CCExitNotify: true, AuthFailTemp: true, DynTLSCrypt: true,
	}
	want := IVProtoDataV2 | IVProtoRequestPush | IVProtoTLSKeyExport |
		IVProtoAuthPendingKW | IVProtoNCPP2P | IVProtoDNSOption |
		IVProtoCCExitNotify | IVProtoAuthFailTemp | IVProtoDynTLSCrypt
	if got := c.IVProto(); got != want {
		t.Fatalf("IVProto = %d, want %d", got, want)
	}
}
