package protocol

import (
	"fmt"
	"runtime"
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

	// Peer-info fields matching OpenVPN C's push_peer_info().
	Platform     string
	TCPNonLinear bool
	MTU          int
	NCP          bool
	Ciphers      string
}

func platformFromGOOS(goos string) string {
	switch goos {
	case "windows":
		return "win"
	case "darwin":
		return "mac"
	case "linux", "android", "freebsd", "openbsd", "netbsd", "solaris":
		return goos
	default:
		return ""
	}
}

// DefaultCapabilities is the capability set of the current client. Only
// features that are fully implemented are enabled.
func DefaultCapabilities() Capabilities {
	return Capabilities{
		DataV2:       true,
		RequestPush:  true,
		Platform:     platformFromGOOS(runtime.GOOS),
		TCPNonLinear: true,
		MTU:          1600,
		NCP:          true,
		Ciphers:      "AES-256-GCM:AES-128-GCM",
	}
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

// PeerInfo builds the key-method-2 peer-info block advertised to the server,
// following the field set/order of OpenVPN C push_peer_info().
func (c Capabilities) PeerInfo(ivVer string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "IV_VER=%s\n", ivVer)
	if c.Platform != "" {
		fmt.Fprintf(&b, "IV_PLAT=%s\n", c.Platform)
	}
	if c.TCPNonLinear {
		b.WriteString("IV_TCPNL=1\n")
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "IV_MTU=%d\n", c.MTU)
	}
	if c.NCP {
		b.WriteString("IV_NCP=2\n")
	}
	if c.Ciphers != "" {
		fmt.Fprintf(&b, "IV_CIPHERS=%s\n", c.Ciphers)
	}
	fmt.Fprintf(&b, "IV_PROTO=%d\n", c.IVProto())
	return b.String()
}
