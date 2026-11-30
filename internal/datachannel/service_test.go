package datachannel

import (
	"testing"
	"time"

	"github.com/apex/log"
	"github.com/soda92/openvpn-go/internal/model"
	"github.com/soda92/openvpn-go/internal/session"
	"github.com/soda92/openvpn-go/internal/workers"
	"github.com/soda92/openvpn-go/pkg/config"
)

// test that we can start and stop the workers
func TestService_StartWorkers(t *testing.T) {
	dataToMuxer := make(chan *model.Packet, 100)
	keyReady := make(chan *session.DataChannelKey)
	muxerToData := make(chan *model.Packet, 100)

	s := Service{
		MuxerToData:          muxerToData,
		DataOrControlToMuxer: &dataToMuxer,
		TUNToData:            make(chan []byte, 100),
		DataToTUN:            make(chan []byte, 100),
		KeyReady:             keyReady,
	}
	workers := workers.NewManager(log.Log)
	session := makeTestingSession()

	opts := makeTestingOptions(t, "AES-128-GCM", "sha512")
	s.StartWorkers(config.NewConfig(config.WithOpenVPNOptions(opts)), workers, session)

	keyReady <- makeTestingDataChannelKey()
	<-session.Ready
	muxerToData <- &model.Packet{Opcode: model.P_DATA_V1, Payload: []byte("aaa")}
	muxerToData <- &model.Packet{Opcode: model.P_DATA_V1, Payload: []byte("bbb")}
	workers.StartShutdown()
	workers.WaitWorkersShutdown()
}

// The server pushes ping=10s; without a client ping the server's 120s
// ping-restart drops a tunnel that still looks connected. This guards the
// timer path (interval shortened to 1s here).
func TestKeepaliveWorkerSendsPing(t *testing.T) {
	sm := makeTestingSession()
	sm.UpdateTunnelInfo(&model.TunnelInfo{Ping: 1})
	wm := workers.NewManager(log.Log)
	ws := &workersState{
		keepalive:      make(chan []byte, 1),
		workersManager: wm,
		sessionManager: sm,
		logger:         log.Log,
	}
	first := make(chan any)
	close(first)
	wm.StartWorker(func() { ws.keepaliveWorker(first) })
	select {
	case payload := <-ws.keepalive:
		if len(payload) != 16 {
			t.Fatalf("keepalive payload = %d bytes, want 16", len(payload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("keepalive worker did not send a ping")
	}
	wm.StartShutdown()
	wm.WaitWorkersShutdown()
}
