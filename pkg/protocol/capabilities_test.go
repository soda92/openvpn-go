package protocol

import "testing"

func TestCapabilitiesDefaultPeerInfo(t *testing.T) {
	c := DefaultCapabilities()
	if got := c.IVProto(); got != IVProtoDataV2 {
		t.Fatalf("default IVProto = %d, want %d", got, IVProtoDataV2)
	}
	want := "IV_VER=2.5.5\nIV_PROTO=2\n"
	if got := c.PeerInfo("2.5.5"); got != want {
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
