package tun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soda92/openvpn-go/internal/model"
	"github.com/soda92/openvpn-go/internal/networkio"
	"github.com/soda92/openvpn-go/internal/session"
	"github.com/soda92/openvpn-go/pkg/config"
)

var (
	// default TLS handshake timeout, in seconds. The gateway can take a
	// while to finish a handshake when another session for the same account
	// is still being torn down, so allow more than the upstream 60s default.
	tlsHandshakeTimeoutSeconds = 120

	// ErrCannotHandshake is the generic error we return when we cannot complete a handshake.
	ErrCannotHandshake = errors.New("openvpn handshake error")
)

// StartTUN initializes and starts the TUN device over the vpn.
// If the passed context expires before the TUN device is ready,
// an error will be returned.
func StartTUN(ctx context.Context, conn networkio.FramingConn, config *config.Config) (*TUN, error) {
	// create a session
	sessionManager, err := session.NewManager(config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// create the TUN that will OWN the connection
	tunnel := newTUN(config.Logger(), conn, sessionManager)

	// start all the workers
	workers := startWorkers(config, conn, sessionManager, tunnel)
	tunnel.whenDone(func() {
		workers.StartShutdown()
		workers.WaitWorkersShutdown()
	})

	tlsTimeout := time.NewTimer(time.Duration(tlsHandshakeTimeoutSeconds) * time.Second)
	defer tlsTimeout.Stop()

	// Report progress while waiting: a handshake can wedge before the first
	// TLS record is written, and the state tells us where.
	progress := time.NewTicker(15 * time.Second)
	defer progress.Stop()
	startedAt := time.Now()

	// Await for the signal from the session manager to tell us we're ready to start accepting data.
	// In practice, this means that we already have a valid TunnelInfo at this point
	// (i.e., three way handshake has completed, and we have valid keys).

	for {
		select {
		case <-sessionManager.Ready:
			return tunnel, nil
		case failure := <-sessionManager.Failure:
			err := fmt.Errorf("%w: %s", ErrCannotHandshake, failure)
			defer func() {
				config.Logger().Warn(err.Error())
				tunnel.Close()
			}()
			return nil, err
		case <-tlsTimeout.C:
			err := fmt.Errorf("%w: %s", ErrCannotHandshake, "tls timeout")
			defer func() {
				config.Logger().Warn(err.Error())
				tunnel.Close()
			}()
			return nil, err
		case <-progress.C:
			config.Logger().Infof("openvpn: still negotiating: state=%s after %s",
				sessionManager.NegotiationState(), time.Since(startedAt).Round(time.Second))
		case <-ctx.Done():
			err := fmt.Errorf("%w: %w", ErrCannotHandshake, ctx.Err())
			defer func() {
				config.Logger().Warn(err.Error())
				tunnel.Close()
			}()
			return nil, err
		}
	}
}

// occExitPacket is the OCC_EXIT data-channel message (occ_magic + opcode 6).
// The server frees the client instance on receipt instead of waiting for
// ping-restart, which matters for single-session accounts that reconnect.
const occExitPacket = "\x28\x7f\x34\x6b\xd4\xef\x7a\x81\x2d\x56\xb8\xd3\xaf\xc5\x45\x9c\x06"

// TUN allows to use channels to read and write. It also OWNS the underlying connection.
// TUN implements net.Conn
type TUN struct {
	// ensure idempotency.
	closeOnce sync.Once

	// conn is the underlying connection.
	conn networkio.FramingConn

	// hangup is used to let methods know the connection is closed.
	hangup chan any

	// logger implements model.Logger
	logger model.Logger

	// network is the underlying network for the passed [networkio.FramingConn].
	network string

	// used to buffer reads from above.
	readBuffer *bytes.Buffer

	// readDeadline is used to set the read deadline.
	readDeadline tunDeadline

	// session is the session manager
	session *session.Manager

	// tunDown moves bytes down to the data channel.
	tunDown chan []byte

	// tunUp moves bytes up from the data channel.
	tunUp chan []byte

	// callback to be executed on shutdown.
	whenDoneFn func()

	// writeDeadline is used to set the write deadline.
	writeDeadline tunDeadline

	// lastActivity is the UnixNano timestamp of the last decrypted data-channel
	// packet (including keepalive pings), used by the provider watchdog.
	lastActivity atomic.Int64

	// abortErr records why the session was closed when the control channel
	// aborts it (for example AUTH_FAILED or a server RESTART). Read/Write
	// return this error instead of net.ErrClosed so the provider can classify
	// the reconnect decision.
	abortMu  sync.Mutex
	abortErr error
}

// newTUN creates a new TUN.
// This function TAKES OWNERSHIP of the conn.
func newTUN(logger model.Logger, conn networkio.FramingConn, session *session.Manager) *TUN {
	return &TUN{
		closeOnce:    sync.Once{},
		conn:         conn,
		hangup:       make(chan any),
		logger:       logger,
		network:      conn.LocalAddr().Network(),
		readBuffer:   &bytes.Buffer{},
		readDeadline: makeTUNDeadline(),
		session:      session,
		tunDown:      make(chan []byte),
		tunUp:        make(chan []byte),
		// this function is explicitely set empty so that we can safely use a callback even if not set.
		whenDoneFn:    func() {},
		writeDeadline: makeTUNDeadline(),
	}
}

// whenDone registers a callback to be called on shutdown.
// This is useful to propagate shutdown to workers.
func (t *TUN) whenDone(fn func()) {
	t.whenDoneFn = fn
}

// Close is an idempotent method that closes the underlying connection (owned by us) and
// potentially executes any registed callback.
func (t *TUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.hangup)
		// We OWN the connection
		t.conn.Close()
		// execute any shutdown callback
		t.whenDoneFn()
	})
	return nil
}

// Abort closes the tunnel with a terminal error so readers/writers see the
// real reason (auth failure, server restart, control channel closed, ...).
func (t *TUN) Abort(err error) {
	if err == nil {
		err = errors.New("openvpn session aborted")
	}
	t.abortMu.Lock()
	if t.abortErr == nil {
		t.abortErr = err
	}
	t.abortMu.Unlock()
	_ = t.Close()
}

func (t *TUN) closedError() error {
	t.abortMu.Lock()
	defer t.abortMu.Unlock()
	if t.abortErr != nil {
		return t.abortErr
	}
	return net.ErrClosed
}

// SendExit tells the server we are leaving (OCC_EXIT) and gives it a moment to
// process it. Best effort: a broken tunnel may have no working data plane, so
// the write deadline is bounded and a failed/canceled write returns at once.
func (t *TUN) SendExit() {
	if t.session.NegotiationState() < model.S_ACTIVE {
		return
	}
	_ = t.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	_, err := t.Write([]byte(occExitPacket))
	_ = t.SetWriteDeadline(time.Time{})
	if err != nil {
		return
	}
	time.Sleep(150 * time.Millisecond)
}

// Read implements net.Conn
func (t *TUN) Read(data []byte) (int, error) {
	for {
		count, _ := t.readBuffer.Read(data)
		if count > 0 {
			// log.Printf("[tunbio] received %d bytes", len(data))
			return count, nil
		}
		if isClosedChan(t.readDeadline.wait()) {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case extra := <-t.tunUp:
			t.readBuffer.Write(extra)
		case <-t.hangup:
			return 0, t.closedError()
		case <-t.readDeadline.wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// Write implements net.Conn
func (t *TUN) Write(data []byte) (int, error) {
	if isClosedChan(t.writeDeadline.wait()) {
		return 0, os.ErrDeadlineExceeded
	}
	select {
	case t.tunDown <- data:
		return len(data), nil
	case <-t.hangup:
		return 0, t.closedError()
	case <-t.writeDeadline.wait():
		return 0, os.ErrDeadlineExceeded
	}
}

// LocalAddr implements net.Conn
func (t *TUN) LocalAddr() net.Addr {
	ip := t.session.TunnelInfo().IP
	return &tunBioAddr{ip, t.network}
}

// RemoteAddr implements net.Conn
func (t *TUN) RemoteAddr() net.Addr {
	gw := t.session.TunnelInfo().GW
	return &tunBioAddr{gw, t.network}
}

// SetDeadline implements net.Conn
func (t *TUN) SetDeadline(tm time.Time) error {
	t.readDeadline.set(tm)
	t.writeDeadline.set(tm)
	return nil
}

// SetReadDeadline implements net.Conn
func (t *TUN) SetReadDeadline(tm time.Time) error {
	t.readDeadline.set(tm)
	return nil
}

// SetWriteDeadline implements net.Conn
func (t *TUN) SetWriteDeadline(tm time.Time) error {
	t.writeDeadline.set(tm)
	return nil
}

// tunBioAddr is the type of address returned by [*TUN]
type tunBioAddr struct {
	addr string
	net  string
}

var _ net.Addr = &tunBioAddr{}

// Network implements net.Addr. It returns the network
// for the underlying connection.
func (t *tunBioAddr) Network() string {
	return t.net
}

// String implements net.Addr
func (t *tunBioAddr) String() string {
	return t.addr
}

// NetMask returns the configured net mask for the TUN interface.
func (t *TUN) NetMask() net.IPMask {
	ip := net.ParseIP(t.session.TunnelInfo().NetMask)
	if v4 := ip.To4(); v4 != nil {
		return net.IPMask(v4)
	}
	return nil
}

// AssignedIP returns the virtual IPv4 address pushed by the server.
func (t *TUN) AssignedIP() net.IP {
	return net.ParseIP(t.session.TunnelInfo().IP)
}

// Gateway returns the pushed route gateway.
func (t *TUN) Gateway() string {
	return t.session.TunnelInfo().GW
}

// PeerID returns the peer-id assigned by the server.
func (t *TUN) PeerID() int {
	return t.session.TunnelInfo().PeerID
}

// PingInterval returns the server-pushed data-channel keepalive interval in
// seconds (0 when the server did not push one).
func (t *TUN) PingInterval() int {
	return t.session.TunnelInfo().Ping
}

// PingRestart returns the server-pushed "restart after no traffic" interval in
// seconds (0 when not pushed).
func (t *TUN) PingRestart() int {
	return t.session.TunnelInfo().PingRestart
}

// NoteActivity records a data-channel packet (including pings).
func (t *TUN) NoteActivity() {
	t.lastActivity.Store(time.Now().UnixNano())
}

// LastActivity returns the last data-channel activity timestamp.
func (t *TUN) LastActivity() time.Time {
	ns := t.lastActivity.Load()
	if ns == 0 {
		return time.Now()
	}
	return time.Unix(0, ns)
}

// Routes returns the pushed split-tunnel routes.
func (t *TUN) Routes() []*net.IPNet {
	return t.session.TunnelInfo().Routes
}

// DNS returns the pushed DNS servers.
func (t *TUN) DNS() []net.IP {
	return t.session.TunnelInfo().DNS
}

// Cipher returns the NCP-negotiated data-channel cipher.
func (t *TUN) Cipher() string {
	return t.session.TunnelInfo().Cipher
}
