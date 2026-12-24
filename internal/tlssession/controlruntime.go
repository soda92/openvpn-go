package tlssession

import (
	"bytes"
	"net"

	pubprotocol "github.com/soda92/openvpn-go/pkg/protocol"
)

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
				ws.abortSession(pubprotocol.NewControlClosedError(err))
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

func (ws *workersState) controlCommands() *pubprotocol.ControlDispatcher {
	ws.controlOnce.Do(func() {
		d := pubprotocol.NewControlDispatcher()
		d.Register(pubprotocol.ControlAuthFailed, func(cmd pubprotocol.ControlCommand) error {
			return pubprotocol.NewAuthFailedError(cmd.Raw)
		})
		d.Register(pubprotocol.ControlRestart, func(cmd pubprotocol.ControlCommand) error {
			return pubprotocol.NewServerRestartError(cmd.Raw)
		})
		d.Register(pubprotocol.ControlExit, func(cmd pubprotocol.ControlCommand) error {
			return pubprotocol.NewServerRestartError(cmd.Raw)
		})
		d.Register(pubprotocol.ControlHalt, func(cmd pubprotocol.ControlCommand) error {
			return pubprotocol.NewServerHaltError(cmd.Raw)
		})
		logPush := func(cmd pubprotocol.ControlCommand) error {
			// PUSH_UPDATE/PUSH_REMOVE live route/DNS changes are not applied to
			// an existing TUN device yet; keep them visible in logs for now.
			ws.logger.Infof("server control: %s", cmd.Raw)
			return nil
		}
		d.Register(pubprotocol.ControlPushReply, logPush)
		d.Register(pubprotocol.ControlPushUpdate, logPush)
		d.Register(pubprotocol.ControlPushRemove, logPush)
		logInfo := func(cmd pubprotocol.ControlCommand) error {
			ws.logger.Infof("server control: %s", cmd.Raw)
			return nil
		}
		d.Register(pubprotocol.ControlInfo, logInfo)
		d.Register(pubprotocol.ControlInfoPre, logInfo)
		d.Register(pubprotocol.ControlAuthPending, logInfo)
		d.Register(pubprotocol.ControlCRResponse, logInfo)
		d.RegisterFallback(func(cmd pubprotocol.ControlCommand) error {
			ws.logger.Warnf("unknown server control message: %s", cmd.Raw)
			return nil
		})
		ws.controlDispatcher = d
	})
	return ws.controlDispatcher
}

func (ws *workersState) handleServerControlMessage(msg string) {
	cmd := pubprotocol.ParseControlCommand(msg)
	if err := ws.controlCommands().Dispatch(cmd); err != nil {
		ws.abortSession(err)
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
