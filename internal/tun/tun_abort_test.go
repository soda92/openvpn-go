package tun

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/apex/log"
	"github.com/soda92/openvpn-go/internal/session"
	"github.com/soda92/openvpn-go/pkg/config"
)

type stubFramingConn struct {
	closed bool
}

func (c *stubFramingConn) ReadRawPacket() ([]byte, error)   { return nil, net.ErrClosed }
func (c *stubFramingConn) WriteRawPacket([]byte) error      { return nil }
func (c *stubFramingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubFramingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *stubFramingConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *stubFramingConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *stubFramingConn) Close() error                     { c.closed = true; return nil }

func TestTUN_AbortReturnsReason(t *testing.T) {
	sm, err := session.NewManager(config.NewConfig())
	if err != nil {
		t.Fatal(err)
	}
	conn := &stubFramingConn{}
	tun := newTUN(log.Log, conn, sm)
	want := errors.New("authentication failed: AUTH_FAILED")
	tun.Abort(want)

	if !conn.closed {
		t.Fatal("underlying connection was not closed")
	}
	if _, err := tun.Read(make([]byte, 4)); err == nil || !strings.Contains(err.Error(), want.Error()) {
		t.Fatalf("Read() error = %v, want %q", err, want.Error())
	}
	if _, err := tun.Write([]byte{1, 2, 3}); err == nil || !strings.Contains(err.Error(), want.Error()) {
		t.Fatalf("Write() error = %v, want %q", err, want.Error())
	}
}
