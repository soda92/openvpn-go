package protocol

import (
	"fmt"
	"strings"
)

// IV_PROTO capability bits from OpenVPN C src/openvpn/ssl.h.
const (
	IVProtoDataV2        = 1 << 1
	IVProtoRequestPush   = 1 << 2
	IVProtoTLSKeyExport  = 1 << 3
	IVProtoAuthPendingKW = 1 << 4
	IVProtoNCPP2P        = 1 << 5
	IVProtoDNSOption     = 1 << 6
	IVProtoCCExitNotify  = 1 << 7
	IVProtoAuthFailTemp  = 1 << 8
	IVProtoDynTLSCrypt   = 1 << 9
)

// Capabilities describes which protocol features this client actually
// implements. IV_PROTO, peer-info and control message handling are derived
// from it in one place so advertising cannot drift from implementation.
type Capabilities struct {
	DataV2        bool
	RequestPush   bool
	TLSKeyExport  bool
	AuthPendingKW bool
	NCPP2P        bool
	DNSOption     bool
	CCExitNotify  bool
	AuthFailTemp  bool
	DynTLSCrypt   bool
}

// DefaultCapabilities is the capability set of the current client. Only
// features that are fully implemented are enabled.
func DefaultCapabilities() Capabilities {
	return Capabilities{DataV2: true}
}

// IVProto encodes the capability set as the integer advertised in IV_PROTO.
func (c Capabilities) IVProto() int {
	v := 0
	if c.DataV2 {
		v |= IVProtoDataV2
	}
	if c.RequestPush {
		v |= IVProtoRequestPush
	}
	if c.TLSKeyExport {
		v |= IVProtoTLSKeyExport
	}
	if c.AuthPendingKW {
		v |= IVProtoAuthPendingKW
	}
	if c.NCPP2P {
		v |= IVProtoNCPP2P
	}
	if c.DNSOption {
		v |= IVProtoDNSOption
	}
	if c.CCExitNotify {
		v |= IVProtoCCExitNotify
	}
	if c.AuthFailTemp {
		v |= IVProtoAuthFailTemp
	}
	if c.DynTLSCrypt {
		v |= IVProtoDynTLSCrypt
	}
	return v
}

// PeerInfo builds the key-method-2 peer-info block advertised to the server.
func (c Capabilities) PeerInfo(ivVer string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "IV_VER=%s\n", ivVer)
	fmt.Fprintf(&b, "IV_PROTO=%d\n", c.IVProto())
	return b.String()
}
