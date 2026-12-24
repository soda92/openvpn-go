package tlssession

import (
	"bytes"
	"fmt"
	"net"
	"strings"
)

// serverControlAction describes how the client should react to a
// post-handshake control-channel command delivered inside the TLS session.
type serverControlAction int

const (
	serverControlUnknown serverControlAction = iota
	serverControlInfo
	serverControlPush
	serverControlAuthFailed
	serverControlReconnect
	serverControlHalt
)

// classifyServerControlMessage mirrors the command dispatch in OpenVPN C's
// parse_incoming_control_channel_command() (src/openvpn/forward.c).
func classifyServerControlMessage(msg string) serverControlAction {
	switch {
	case strings.HasPrefix(msg, "AUTH_FAILED"):
		return serverControlAuthFailed
	case strings.HasPrefix(msg, "PUSH_"):
		return serverControlPush
	case strings.HasPrefix(msg, "RESTART"):
		return serverControlReconnect
	case strings.HasPrefix(msg, "HALT"):
		return serverControlHalt
	case strings.HasPrefix(msg, "INFO_PRE"), strings.HasPrefix(msg, "INFO"):
		return serverControlInfo
	case strings.HasPrefix(msg, "CR_RESPONSE"):
		return serverControlInfo
	case strings.HasPrefix(msg, "AUTH_PENDING"):
		return serverControlInfo
	case strings.HasPrefix(msg, "EXIT"):
		return serverControlReconnect
	default:
		return serverControlUnknown
	}
}

// extractControlCommands splits a decrypted TLS control-channel byte stream
// into NUL-terminated command strings. OpenVPN sends each command with a
// trailing NUL and a single TLS record/read may contain multiple commands or
// only a fragment of one.
func extractControlCommands(pending []byte) ([]string, []byte) {
	var commands []string
	for {
		idx := bytes.IndexByte(pending, 0)
		if idx < 0 {
			return commands, pending
		}
		if idx > 0 {
			commands = append(commands, string(pending[:idx]))
		}
		pending = pending[idx+1:]
	}
}

// readControlMessages continuously consumes decrypted control-channel bytes
// from the TLS session after PUSH_REPLY. Without a reader, controlchannel's
// unbuffered TLSRecordUp delivery would block forever on the first server
// command and the client would ignore AUTH_FAILED/RESTART/EXIT/PUSH_UPDATE.
func (ws *workersState) readControlMessages(tlsConn net.Conn) {
	buf := make([]byte, 4096)
	var pending []byte
	for {
		n, err := tlsConn.Read(buf)
		if err != nil {
			ws.connMu.Lock()
			active := ws.tlsConn == tlsConn
			ws.connMu.Unlock()
			if active {
				ws.abortSession(fmt.Errorf("control channel closed: %w", err))
			}
			return
		}
		if n == 0 {
			continue
		}
		pending = append(pending, buf[:n]...)
		var commands []string
		commands, pending = extractControlCommands(pending)
		for _, command := range commands {
			ws.handleServerControlMessage(command)
		}
		if len(pending) > 64<<10 {
			ws.logger.Warnf("tlssession: dropping oversized unterminated control message (%d bytes)", len(pending))
			pending = nil
		}
	}
}

func (ws *workersState) handleServerControlMessage(msg string) {
	switch classifyServerControlMessage(msg) {
	case serverControlAuthFailed:
		ws.abortSession(fmt.Errorf("authentication failed: %s", msg))
	case serverControlReconnect:
		ws.abortSession(fmt.Errorf("server requested reconnect: %s", msg))
	case serverControlHalt:
		ws.abortSession(fmt.Errorf("server pushed halt: %s", msg))
	case serverControlPush:
		// PUSH_REPLY/UPDATE/REMOVE is logged. PUSH_UPDATE/PUSH_REMOVE live
		// route/DNS changes are not applied to an existing TUN device yet.
		ws.logger.Infof("server control: %s", msg)
	case serverControlInfo:
		ws.logger.Infof("server control: %s", msg)
	default:
		ws.logger.Warnf("unknown server control message: %s", msg)
	}
}

func (ws *workersState) abortSession(err error) {
	ws.fatalOnce.Do(func() {
		ws.logger.Warnf("openvpn control: %v", err)
		if ws.onFatal != nil {
			ws.onFatal(err)
			return
		}
		// Fallback for callers that only wire sessionManager.Failure during
		// startup: make a best-effort non-blocking notification.
		select {
		case ws.sessionManager.Failure <- err:
		default:
		}
	})
}
