package tlssession

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/soda92/openvpn-go/internal/model"
	"github.com/soda92/openvpn-go/internal/session"
	"github.com/soda92/openvpn-go/internal/workers"
	"github.com/soda92/openvpn-go/pkg/config"
	pubprotocol "github.com/soda92/openvpn-go/pkg/protocol"

	tls "github.com/refraction-networking/utls"
)

var (
	serviceName = "tlssession"
)

// Service is the tlssession service. Make sure you initialize
// the channels before invoking [Service.StartWorkers].
type Service struct {
	// NotifyTLS is a channel where we receive incoming notifications.
	NotifyTLS chan *model.Notification

	// KeyUP is used to send newly negotiated data channel keys ready to be
	// used.
	KeyUp *chan *session.DataChannelKey

	// TLSRecordUp is data coming up from the control channel layer to us.
	// TODO(ainghazal): considere renaming when we have merged the whole
	// set of components. This name might not give a good idea of what the bytes being
	// moved around are - this is a serialized control channel packet, which is
	// mainly used to do the initial handshake and then receive control
	// packets encrypted with this TLS session.
	TLSRecordUp chan []byte

	// TLSRecordDown is data being transferred down from us to the control
	// channel.
	TLSRecordDown *chan []byte

	// OnFatal, when set, is called when a post-handshake control message
	// terminates the session (AUTH_FAILED, RESTART, HALT, EXIT) or when the
	// TLS control channel closes unexpectedly.
	OnFatal func(error)
}

// StartWorkers starts the tlssession workers. See the [ARCHITECTURE]
// file for more information about the packet-muxer workers.
//
// [ARCHITECTURE]: https://github.com/soda92/openvpn-go/blob/main/ARCHITECTURE.md
func (svc *Service) StartWorkers(
	config *config.Config,
	workersManager *workers.Manager,
	sessionManager *session.Manager,
) {
	ws := &workersState{
		keyUp:          *svc.KeyUp,
		logger:         config.Logger(),
		notifyTLS:      svc.NotifyTLS,
		options:        config.OpenVPNOptions(),
		tlsRecordDown:  *svc.TLSRecordDown,
		tlsRecordUp:    svc.TLSRecordUp,
		sessionManager: sessionManager,
		workersManager: workersManager,
		onFatal:        svc.OnFatal,
		capabilities:   protocolCapabilities(config),
	}
	workersManager.StartWorker(ws.worker)
}

func protocolCapabilities(cfg *config.Config) pubprotocol.Capabilities {
	caps := cfg.Capabilities()
	if opts := cfg.OpenVPNOptions(); opts != nil && len(opts.DataCiphers) > 0 {
		caps.Ciphers = strings.Join(opts.DataCiphers, ":")
	}
	return caps
}

// workersState contains the control channel state.
type workersState struct {
	logger         model.Logger
	notifyTLS      <-chan *model.Notification
	options        *config.OpenVPNOptions
	tlsRecordDown  chan<- []byte
	tlsRecordUp    <-chan []byte
	keyUp          chan<- *session.DataChannelKey
	sessionManager *session.Manager
	workersManager *workers.Manager
	onFatal        func(error)
	capabilities   pubprotocol.Capabilities

	connMu            sync.Mutex
	tlsConn           net.Conn
	tlsBio            *tlsBio
	fatalOnce         sync.Once
	controlOnce       sync.Once
	controlDispatcher *pubprotocol.ControlDispatcher
}

type tlsAuthResult struct {
	conn net.Conn
	err  error
}

// worker is the main loop of the tlssession
func (ws *workersState) worker() {
	workerName := fmt.Sprintf("%s: worker", serviceName)

	defer func() {
		ws.closeActiveTLS()
		ws.workersManager.OnWorkerDone(workerName)
		ws.workersManager.StartShutdown()
	}()

	ws.logger.Debugf("%s: started", workerName)
	for {
		select {
		case notif := <-ws.notifyTLS:
			if notif != nil && (notif.Flags&model.NotificationReset) != 0 {
				ws.closeActiveTLS()
				if err := ws.tlsAuth(); err != nil {

					// TODO(ainghazal): pass the failure to the tracer too.

					if errors.Is(err, ErrBadCA) {
						ws.sessionManager.Failure <- err
						return
					}
					// The following errors are not handled, will just appear
					// as warnings in the log. We should catch any errors that we want to
					// deal with as unrecoverable failures in the block above.
					ws.logger.Warnf("%s: %s", workerName, err.Error())
				}
			}

		case <-ws.workersManager.ShouldShutdown():
			return
		}
	}
}

func (ws *workersState) setActiveTLS(tlsConn net.Conn, bio *tlsBio) {
	ws.connMu.Lock()
	ws.tlsConn = tlsConn
	ws.tlsBio = bio
	ws.connMu.Unlock()
}

func (ws *workersState) closeActiveTLS() {
	ws.connMu.Lock()
	tlsConn := ws.tlsConn
	bio := ws.tlsBio
	ws.tlsConn = nil
	ws.tlsBio = nil
	ws.connMu.Unlock()
	// Close the BIO first: tls.Conn.Close may try to emit close_notify via
	// tlsBio.Write, and closing the BIO hangup unblocks that write even if
	// the control-channel workers have already stopped.
	if bio != nil {
		_ = bio.Close()
	}
	if tlsConn != nil {
		_ = tlsConn.Close()
	}
}

// tlsAuth runs the TLS handshake/auth/push exchange and then keeps the TLS
// control session alive so post-handshake server commands can be processed.
func (ws *workersState) tlsAuth() error {
	// create the BIO to use channels as a socket
	conn := newTLSBio(ws.logger, ws.tlsRecordUp, ws.tlsRecordDown)

	// we construct the certCfg from options, that has access to the certificate material
	certCfg, err := newCertConfigFromOptions(ws.options)
	if err != nil {
		_ = conn.Close()
		return err
	}

	// tlsConf is a tls.Config obtained from our own initialization function
	tlsConf, err := initTLSFn(certCfg)
	if err != nil {
		_ = conn.Close()
		return err
	}

	// Run the handshake/auth exchange in a goroutine so worker shutdown can
	// interrupt it by closing the BIO.
	resCh := make(chan tlsAuthResult, 1)
	go func() {
		tlsConn, err := ws.doTLSAuth(conn, tlsConf)
		resCh <- tlsAuthResult{conn: tlsConn, err: err}
	}()

	select {
	case res := <-resCh:
		if res.err != nil {
			_ = conn.Close()
			return res.err
		}
		ws.setActiveTLS(res.conn, conn)
		// Keep consuming decrypted control-channel payloads for the lifetime
		// of the TLS session. Otherwise controlchannel blocks forever on
		// TLSRecordUp after the first post-handshake server message.
		go ws.readControlMessages(res.conn)
		return nil
	case <-ws.workersManager.ShouldShutdown():
		_ = conn.Close()
		return workers.ErrShutdown
	}
}

// doTLSAuth performs the TLS handshake, auth key exchange and PUSH exchange.
// On success it returns the live TLS connection (owned by the worker) so the
// control-channel reader can continue using it.
func (ws *workersState) doTLSAuth(conn net.Conn, config *tls.Config) (net.Conn, error) {
	ws.logger.Debug("tlsession: doTLSAuth: started")
	defer ws.logger.Debug("tlssession: doTLSAuth: done")

	// do the TLS handshake
	tlsConn, err := tlsHandshakeFn(conn, config)
	if err != nil {
		return nil, err
	}

	// we need the active key to create the first control message
	activeKey, err := ws.sessionManager.ActiveKey()
	if err != nil {
		return nil, err
	}

	// send the first control message with random material
	if err := ws.sendAuthRequestMessage(tlsConn, activeKey); err != nil {
		return nil, err
	}
	ws.sessionManager.SetNegotiationState(model.S_SENT_KEY)

	// read the server's keySource and options
	remoteKey, serverOptions, err := ws.recvAuthReplyMessage(tlsConn)
	if err != nil {
		return nil, err
	}
	ws.logger.Debugf("Remote options: %s", serverOptions)

	// init the tunnel info
	if err := ws.sessionManager.InitTunnelInfo(serverOptions); err != nil {
		return nil, err
	}

	// add the remote key to the active key
	activeKey.AddRemoteKey(remoteKey)
	ws.sessionManager.SetNegotiationState(model.S_GOT_KEY)

	// OpenVPN C delays its first PUSH_REQUEST by about 1s after connection
	// establishment (wait_for_connect coarse timer). This env-gated delay is
	// for protocol A/B experiments only.
	if raw := os.Getenv("VPNGUI_OPENVPN_PUSH_DELAY"); raw != "" {
		if delay, err := time.ParseDuration(raw); err == nil && delay > 0 {
			ws.logger.Infof("tlssession: delaying PUSH_REQUEST by %s", delay)
			select {
			case <-time.After(delay):
			case <-ws.workersManager.ShouldShutdown():
				return nil, workers.ErrShutdown
			}
		}
	}

	// send the push request
	if err := ws.sendPushRequestMessage(tlsConn); err != nil {
		return nil, err
	}

	// obtain tunnel info from the push response
	tinfo, err := ws.recvPushResponseMessage(tlsConn)
	if err != nil {
		return nil, err
	}

	// update with extra information obtained from push response
	ws.sessionManager.UpdateTunnelInfo(tinfo)

	// progress to the ACTIVE state
	ws.sessionManager.SetNegotiationState(model.S_ACTIVE)

	// notify the datachannel that we've got a key pair ready to use
	select {
	case ws.keyUp <- activeKey:
	case <-ws.workersManager.ShouldShutdown():
		return nil, workers.ErrShutdown
	}

	return tlsConn, nil
}

// sendAuthRequestMessage sends the auth request message
func (ws *workersState) sendAuthRequestMessage(tlsConn net.Conn, activeKey *session.DataChannelKey) error {
	// this message is sending our options and asking the server to get AUTH
	ctrlMsg, err := encodeClientControlMessageAsBytesWithCapabilities(activeKey.Local(), ws.options, ws.capabilities)
	if err != nil {
		return err
	}

	// let's fire off the message
	_, err = tlsConn.Write(ctrlMsg)
	return err
}

// recvAuthReplyMessage reads and parses the first control response.
func (ws *workersState) recvAuthReplyMessage(conn net.Conn) (*session.KeySource, string, error) {
	// read raw bytes
	buffer := make([]byte, 1<<17)
	count, err := conn.Read(buffer)
	if err != nil {
		return nil, "", err
	}
	data := buffer[:count]

	// parse what we received
	return parseServerControlMessage(data)
}

// sendPushRequestMessage sends the push request message
func (ws *workersState) sendPushRequestMessage(conn net.Conn) error {
	data := append([]byte("PUSH_REQUEST"), 0x00)
	_, err := conn.Write(data)
	return err
}

// recvPushResponseMessage receives and parses the push response message
func (ws *workersState) recvPushResponseMessage(conn net.Conn) (*model.TunnelInfo, error) {
	// OpenVPN resends PUSH_REQUEST every 5s until the server answers. Some
	// gateways only respond to the second request, so drive the retries from
	// a ticker while the TLS read blocks.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := ws.sendPushRequestMessage(conn); err != nil {
					return
				}
			case <-stop:
				return
			}
		}
	}()

	buffer := make([]byte, 1<<16)
	var data []byte
	for {
		count, err := conn.Read(buffer)
		if err != nil {
			return nil, err
		}
		data = append(data, buffer[:count]...)
		if bytes.IndexByte(data, 0) >= 0 {
			break
		}
		if len(data) > 1<<20 {
			return nil, errors.New("push reply too large")
		}
	}
	return parseServerPushReply(ws.logger, data)
}
