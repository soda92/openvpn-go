package session

import (
	"testing"

	"github.com/soda92/openvpn-go/internal/model"
	ipprotocol "github.com/soda92/openvpn-go/internal/protocol"
	"github.com/soda92/openvpn-go/pkg/config"
)

func TestTunnelInfoPreservesKeepalive(t *testing.T) {
	m, err := NewManager(config.NewConfig())
	if err != nil {
		t.Fatal(err)
	}
	m.UpdateTunnelInfo(&model.TunnelInfo{Ping: 10, PingRestart: 120})
	got := m.TunnelInfo()
	if got.Ping != 10 || got.PingRestart != 120 {
		t.Fatalf("keepalive lost: ping=%d restart=%d", got.Ping, got.PingRestart)
	}
}

func TestManagerDelegatesProtocolStateAndEpochs(t *testing.T) {
	m, err := NewManager(config.NewConfig())
	if err != nil {
		t.Fatal(err)
	}
	if id, err := m.LocalDataPacketID(); err != nil || id != 1 {
		t.Fatalf("first data packet id = %d, %v", id, err)
	}
	if id, err := m.LocalDataPacketID(); err != nil || id != 2 {
		t.Fatalf("second data packet id = %d, %v", id, err)
	}
	go func() { <-m.Ready }()
	m.SetNegotiationState(model.S_GENERATED_KEYS)
	e, ok := m.ProtocolSession().Epoch(m.CurrentKeyID())
	if !ok || e.State != ipprotocol.KeyActive {
		t.Fatalf("active epoch = %+v, ok=%v", e, ok)
	}
}
