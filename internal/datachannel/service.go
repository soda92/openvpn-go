package datachannel

//
// OpenVPN data channel
//

import (
	"fmt"
	"sync"
	"time"

	"github.com/soda92/openvpn-go/internal/model"
	"github.com/soda92/openvpn-go/internal/session"
	"github.com/soda92/openvpn-go/internal/workers"
	"github.com/soda92/openvpn-go/pkg/config"
)

var (
	serviceName = "datachannel"
)

// Service is the datachannel service. Make sure you initialize
// the channels before invoking [Service.StartWorkers].
type Service struct {
	// MuxerToData moves packets up to us
	MuxerToData chan *model.Packet

	// DataOrControlToMuxer is a shared channel to write packets to the muxer layer below
	DataOrControlToMuxer *chan *model.Packet

	// TUNToData moves bytes down from the TUN layer above
	TUNToData chan []byte

	// DataToTUN moves bytes up from us to the TUN layer above us
	DataToTUN chan []byte

	// KeyReady is where the TLSState layer passes us any new keys
	KeyReady chan *session.DataChannelKey

	// OnActivity, when set, is called after any successful data-channel
	// decryption (including keepalive pings). Used for data-plane liveness.
	OnActivity func()
}

// StartWorkers starts the data-channel workers.
//
// We start three workers:
//
// 1. moveUpWorker BLOCKS on dataPacketUp to read a packet coming from the muxer and
// eventually BLOCKS on tunUp to deliver it;
//
// 2. moveDownWorker BLOCKS on tunDown to read a packet and
// eventually BLOCKS on dataOrControlToMuxer to deliver it;
//
// 3. keyWorker BLOCKS on keyUp to read a dataChannelKey and
// initializes the internal state with the resulting key;
func (s *Service) StartWorkers(
	config *config.Config,
	workersManager *workers.Manager,
	sessionManager *session.Manager,
) {
	dc, err := NewDataChannelFromOptions(config.Logger(), config.OpenVPNOptions(), sessionManager)
	if err != nil {
		config.Logger().Warnf("cannot initialize channel %v", err)
		return
	}
	ws := &workersState{
		dataChannel:          dc,
		dataOrControlToMuxer: *s.DataOrControlToMuxer,
		dataToTUN:            s.DataToTUN,
		keyReady:             s.KeyReady,
		onActivity:           s.OnActivity,
		logger:               config.Logger(),
		muxerToData:          s.MuxerToData,
		sessionManager:       sessionManager,
		tunToData:            s.TUNToData,
		keepalive:            make(chan []byte, 1),
		workersManager:       workersManager,
	}

	firstKeyReady := make(chan any)

	workersManager.StartWorker(ws.moveUpWorker)
	workersManager.StartWorker(func() { ws.moveDownWorker(firstKeyReady) })
	workersManager.StartWorker(func() { ws.keyWorker(firstKeyReady) })
	workersManager.StartWorker(func() { ws.keepaliveWorker(firstKeyReady) })
}

// workersState contains the data channel state.
type workersState struct {
	dataChannel          *DataChannel
	dataOrControlToMuxer chan<- *model.Packet
	dataToTUN            chan<- []byte
	keyReady             <-chan *session.DataChannelKey
	onActivity           func()
	logger               model.Logger
	muxerToData          <-chan *model.Packet
	sessionManager       *session.Manager
	tunToData            <-chan []byte
	keepalive            chan []byte
	workersManager       *workers.Manager
}

// moveDownWorker moves packets down the stack. It will BLOCK on PacketDown
func (ws *workersState) moveDownWorker(firstKeyReady <-chan any) {
	workerName := serviceName + ":moveDownWorker"
	defer func() {
		ws.workersManager.OnWorkerDone(workerName)
		ws.workersManager.StartShutdown()
	}()

	ws.logger.Debugf("%s: started", workerName)

	select {
	// wait for the first key to be ready
	case <-firstKeyReady:
		for {
			select {
			case data := <-ws.tunToData:
				// TODO: writePacket should get the ACTIVE KEY (verify this)
				packet, err := ws.dataChannel.writePacket(data)
				if err != nil {
					ws.logger.Warnf("error encrypting: %v", err)
					continue
				}

				select {
				case ws.dataOrControlToMuxer <- packet:
				case <-ws.workersManager.ShouldShutdown():
					return
				}

			case payload := <-ws.keepalive:
				// Keepalive pings are data-channel packets with a 16-byte
				// payload. Sending one keeps the server's ping-restart timer
				// alive and refreshes NAT mappings.
				packet, err := ws.dataChannel.writePacket(payload)
				if err != nil {
					ws.logger.Warnf("error encrypting keepalive: %v", err)
					continue
				}
				select {
				case ws.dataOrControlToMuxer <- packet:
				case <-ws.workersManager.ShouldShutdown():
					return
				}

			case <-ws.workersManager.ShouldShutdown():
				return
			}
		}
	case <-ws.workersManager.ShouldShutdown():
		return
	}
}

// moveUpWorker moves packets up the stack
func (ws *workersState) moveUpWorker() {
	workerName := fmt.Sprintf("%s: moveUpWorker", serviceName)

	defer func() {

		ws.workersManager.OnWorkerDone(workerName)
		ws.workersManager.StartShutdown()
	}()
	ws.logger.Debugf("%s: started", workerName)

	for {
		select {
		// TODO: opportunistically try to kill lame duck

		case pkt := <-ws.muxerToData:
			// TODO(ainghazal): factor out as handler function
			decrypted, err := ws.dataChannel.readPacket(pkt)
			if err != nil {
				ws.logger.Warnf("error decrypting: %v", err)
				continue
			}
			if ws.onActivity != nil {
				ws.onActivity()
			}

			if len(decrypted) == 16 {
				// OpenVPN keepalive ping: echo the payload back so the server
				// sees traffic and does not hit ping-restart.
				select {
				case ws.keepalive <- append([]byte(nil), decrypted...):
				default:
				}
				continue
			}

			// POSSIBLY BLOCK writing up towards TUN
			ws.dataToTUN <- decrypted
		case <-ws.workersManager.ShouldShutdown():
			return
		}
	}
}

// keyWorker receives notifications from key ready
func (ws *workersState) keyWorker(firstKeyReady chan<- any) {
	workerName := fmt.Sprintf("%s: keyWorker", serviceName)

	defer func() {
		ws.workersManager.OnWorkerDone(workerName)
		ws.workersManager.StartShutdown()
	}()

	ws.logger.Debugf("%s: started", workerName)
	once := &sync.Once{}

	for {
		select {
		case key := <-ws.keyReady:
			// TODO(ainghazal): thread safety here - need to lock.
			// When we actually get to key rotation, we need to add locks.
			// Use RW lock, reader locks.

			err := ws.dataChannel.setupKeys(key)
			if err != nil {
				ws.logger.Warnf("error on key derivation: %v", err)
				continue
			}
			ws.sessionManager.SetNegotiationState(model.S_GENERATED_KEYS)
			once.Do(func() {
				close(firstKeyReady)
			})

		case <-ws.workersManager.ShouldShutdown():
			return
		}
	}
}

const openVPNPingPayload = "\x2a\x18\x7b\xf3\x64\x1e\xb4\xcb\x07\xed\x2d\x0a\x98\x1f\xc7\x48"

// keepaliveWorker sends a data-channel ping at the interval pushed by the
// server (PING_REPLY "ping N"). Without it the server's ping-restart drops the
// session even though the control channel still looks connected.
func (ws *workersState) keepaliveWorker(firstKeyReady <-chan any) {
	workerName := serviceName + ":keepaliveWorker"
	defer func() {
		ws.workersManager.OnWorkerDone(workerName)
		ws.workersManager.StartShutdown()
	}()

	select {
	case <-firstKeyReady:
	case <-ws.workersManager.ShouldShutdown():
		return
	}
	interval := ws.sessionManager.TunnelInfo().Ping
	if interval <= 0 {
		ws.logger.Debugf("%s: server did not push ping; keepalive disabled", workerName)
		select {
		case <-ws.workersManager.ShouldShutdown():
		}
		return
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			select {
			case ws.keepalive <- []byte(openVPNPingPayload):
			default:
			}
		case <-ws.workersManager.ShouldShutdown():
			return
		}
	}
}
