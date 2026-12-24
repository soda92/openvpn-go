package datachannel

import (
	"errors"
	"testing"
	"time"

	"github.com/apex/log"
	"github.com/soda92/openvpn-go/internal/model"
	"github.com/soda92/openvpn-go/internal/session"
	"github.com/soda92/openvpn-go/internal/workers"
	"github.com/soda92/openvpn-go/pkg/config"
)

func TestDataChannelStateReplayWindow(t *testing.T) {
	st := &dataChannelState{}
	if !errors.Is(st.AcceptRemotePacketID(0), ErrReplayAttack) {
		t.Fatal("packet id 0 must be rejected")
	}
	if err := st.AcceptRemotePacketID(5); err != nil {
		t.Fatalf("first packet id rejected: %v", err)
	}
	if !errors.Is(st.AcceptRemotePacketID(5), ErrReplayAttack) {
		t.Fatal("duplicate packet id must be rejected")
	}
	// Reordering inside the 64-packet window is allowed once.
	if err := st.AcceptRemotePacketID(4); err != nil {
		t.Fatalf("in-window reordered packet rejected: %v", err)
	}
	if !errors.Is(st.AcceptRemotePacketID(4), ErrReplayAttack) {
		t.Fatal("duplicate reordered packet must be rejected")
	}
	if err := st.AcceptRemotePacketID(2); err != nil {
		t.Fatalf("in-window older packet rejected: %v", err)
	}

	old := &dataChannelState{}
	if err := old.AcceptRemotePacketID(100); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(old.AcceptRemotePacketID(36), ErrReplayAttack) {
		t.Fatal("packet exactly 64 behind must be rejected")
	}
	if err := old.AcceptRemotePacketID(37); err != nil {
		t.Fatalf("packet 63 behind should be accepted: %v", err)
	}

	// Legacy direct remotePacketID initialization behaves like the highest
	// already seen packet.
	legacy := &dataChannelState{}
	legacy.SetRemotePacketID(0x42)
	if err := legacy.AcceptRemotePacketID(0x43); err != nil {
		t.Fatalf("next packet after legacy state rejected: %v", err)
	}
	if !errors.Is(legacy.AcceptRemotePacketID(0x42), ErrReplayAttack) {
		t.Fatal("legacy duplicate must be rejected")
	}
}

func TestDataChannelReadPacketRejectsAEADReplay(t *testing.T) {
	st := makeTestingStateAEAD()
	dc := &DataChannel{
		options:        &config.OpenVPNOptions{},
		sessionManager: makeTestingSession(),
		state:          st,
		decodeFn: func(model.Logger, []byte, model.Opcode, byte, model.PeerID, *session.Manager, *dataChannelState) (*encryptedData, error) {
			return &encryptedData{ciphertext: []byte{1}}, nil
		},
		decryptFn: func([]byte, *encryptedData) ([]byte, error) {
			return []byte("hello"), nil
		},
	}
	// P_DATA_V1 payload begins with the 32-bit packet id.
	pkt := &model.Packet{Opcode: model.P_DATA_V1, Payload: []byte{0, 0, 0, 1, 0xaa}}
	got, err := dc.readPacket(pkt)
	if err != nil || string(got) != "hello" {
		t.Fatalf("first readPacket() = %q, %v", got, err)
	}
	if _, err := dc.readPacket(pkt); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("second readPacket() error = %v, want ErrReplayAttack", err)
	}
}

func TestMoveUpWorkerDropsPingWithoutEcho(t *testing.T) {
	state := makeTestingStateAEAD()
	dc := &DataChannel{
		options:        &config.OpenVPNOptions{},
		sessionManager: makeTestingSession(),
		state:          state,
		decodeFn: func(model.Logger, []byte, model.Opcode, byte, model.PeerID, *session.Manager, *dataChannelState) (*encryptedData, error) {
			return &encryptedData{ciphertext: []byte{1}}, nil
		},
		decryptFn: func([]byte, *encryptedData) ([]byte, error) {
			return append([]byte(nil), openVPNPingPayload...), nil
		},
	}
	wm := workers.NewManager(log.Log)
	muxerToData := make(chan *model.Packet, 1)
	dataToTUN := make(chan []byte, 1)
	keepalive := make(chan []byte, 1)
	ws := &workersState{
		dataChannel:    dc,
		muxerToData:    muxerToData,
		dataToTUN:      dataToTUN,
		keepalive:      keepalive,
		sessionManager: makeTestingSession(),
		logger:         log.Log,
		workersManager: wm,
	}
	wm.StartWorker(ws.moveUpWorker)
	muxerToData <- &model.Packet{Opcode: model.P_DATA_V1, Payload: []byte{0, 0, 0, 1}}
	select {
	case data := <-dataToTUN:
		t.Fatalf("ping delivered to TUN: %x", data)
	case echo := <-keepalive:
		t.Fatalf("ping echoed back: %x", echo)
	case <-time.After(200 * time.Millisecond):
	}
	wm.StartShutdown()
	wm.WaitWorkersShutdown()
}

func TestKeepaliveWorkerResetsOnOutboundActivity(t *testing.T) {
	sm := makeTestingSession()
	sm.UpdateTunnelInfo(&model.TunnelInfo{Ping: 1})
	wm := workers.NewManager(log.Log)
	ws := &workersState{
		keepalive:      make(chan []byte, 1),
		sent:           make(chan struct{}, 1),
		workersManager: wm,
		sessionManager: sm,
		logger:         log.Log,
	}
	first := make(chan any)
	close(first)
	wm.StartWorker(func() { ws.keepaliveWorker(first) })
	time.Sleep(500 * time.Millisecond)
	ws.sent <- struct{}{}
	select {
	case <-ws.keepalive:
		t.Fatal("ping sent before a full idle interval after outbound traffic")
	case <-time.After(800 * time.Millisecond):
	}
	select {
	case payload := <-ws.keepalive:
		if len(payload) != 16 {
			t.Fatalf("keepalive payload = %d bytes, want 16", len(payload))
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("keepalive worker did not send a ping after becoming idle")
	}
	wm.StartShutdown()
	wm.WaitWorkersShutdown()
}
