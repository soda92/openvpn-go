package session

import (
	"testing"

	"github.com/soda92/openvpn-go/internal/model"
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
