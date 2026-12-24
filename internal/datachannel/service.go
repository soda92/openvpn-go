package datachannel

//
// OpenVPN data channel
//

import (
	"bytes"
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
		sent:                 make(chan struct{}, 1),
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
	sent                 chan struct{}
	workersManager       *workers.Manager
}

// noteOutbound records that a data-channel packet was written to the network
// pipeline. OpenVPN resets its ping send timer on every outgoing link packet,
// so the keepalive worker only sends a ping after a full idle interval.
func (ws *workersState) noteOutbound() {
	if ws.sent == nil {
		return
	}
	select {
	case ws.sent <- struct{}{}:
	default:
	}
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
					ws.noteOutbound()
				case <-ws.workersManager.ShouldShutdown():
					return
				}

			case payload := <-ws.keepalive:
				// Keepalive pings are data-channel packets with the standard
				// 16-byte ping payload. Sending one keeps the server's
				// ping-restart timer alive and refreshes NAT mappings.
				packet, err := ws.dataChannel.writePacket(payload)
				if err != nil {
					ws.logger.Warnf("error encrypting keepalive: %v", err)
					continue
				}
				select {
				case ws.dataOrControlToMuxer <- packet:
					ws.noteOutbound()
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

			if bytes.Equal(decrypted, openVPNPingPayload) {
				// OpenVPN C treats an incoming ping as authenticated link
				// activity and drops it. It does not echo it back.
				continue
			}

			// POSSIBLY BLOCK writing up towards TUN, but unblock on shutdown
			// so Abort/Close cannot deadlock waiting for all workers.
			select {
			case ws.dataToTUN <- decrypted:
			case <-ws.workersManager.ShouldShutdown():
				return
			}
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

var openVPNPingPayload = []byte{0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48}

// keepaliveWorker sends a data-channel ping after one full pushed ping
// interval without outgoing traffic (ping N). Any outgoing data-channel
// packet resets the timer, matching OpenVPN's ping_send_interval semantics.
// Without it the server's ping-restart drops the session even though the
// control channel still looks connected.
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
	timeout := time.Duration(interval) * time.Second
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ws.sent:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(timeout)
		case <-timer.C:
			select {
			case ws.keepalive <- append([]byte(nil), openVPNPingPayload...):
			default:
			}
			timer.Reset(timeout)
		case <-ws.workersManager.ShouldShutdown():
			return
		}
	}
}
