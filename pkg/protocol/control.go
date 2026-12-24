package protocol

import (
	"log"
	"strings"
	"sync"
)

// ControlKind classifies a post-handshake server control command.
type ControlKind int

const (
	ControlUnknown ControlKind = iota
	ControlInfo
	ControlInfoPre
	ControlPushReply
	ControlPushUpdate
	ControlPushRemove
	ControlAuthFailed
	ControlAuthPending
	ControlRestart
	ControlHalt
	ControlExit
	ControlCRResponse
)

func (k ControlKind) String() string {
	switch k {
	case ControlInfo:
		return "INFO"
	case ControlInfoPre:
		return "INFO_PRE"
	case ControlPushReply:
		return "PUSH_REPLY"
	case ControlPushUpdate:
		return "PUSH_UPDATE"
	case ControlPushRemove:
		return "PUSH_REMOVE"
	case ControlAuthFailed:
		return "AUTH_FAILED"
	case ControlAuthPending:
		return "AUTH_PENDING"
	case ControlRestart:
		return "RESTART"
	case ControlHalt:
		return "HALT"
	case ControlExit:
		return "EXIT"
	case ControlCRResponse:
		return "CR_RESPONSE"
	default:
		return "UNKNOWN"
	}
}

// ControlCommand is a structured post-handshake control message. Raw keeps
// the original NUL-stripped payload for logs and future handlers.
type ControlCommand struct {
	Kind   ControlKind
	Name   string
	Raw    string
	Reason string
}

func commandName(raw string) string {
	name := raw
	if i := strings.IndexAny(name, ", "); i >= 0 {
		name = name[:i]
	}
	return name
}

func commandReason(raw, name string) string {
	if strings.HasPrefix(raw, name+",") {
		return strings.TrimPrefix(raw, name+",")
	}
	return ""
}

// ParseControlCommand mirrors OpenVPN C parse_incoming_control_channel_command.
func ParseControlCommand(raw string) ControlCommand {
	name := commandName(raw)
	cmd := ControlCommand{Kind: ControlUnknown, Name: name, Raw: raw}
	switch {
	case strings.HasPrefix(raw, "AUTH_FAILED"):
		cmd.Kind = ControlAuthFailed
		cmd.Name = "AUTH_FAILED"
		cmd.Reason = commandReason(raw, "AUTH_FAILED")
	case strings.HasPrefix(raw, "PUSH_REPLY"):
		cmd.Kind = ControlPushReply
		cmd.Name = "PUSH_REPLY"
	case strings.HasPrefix(raw, "PUSH_UPDATE"):
		cmd.Kind = ControlPushUpdate
		cmd.Name = "PUSH_UPDATE"
	case strings.HasPrefix(raw, "PUSH_REMOVE"):
		cmd.Kind = ControlPushRemove
		cmd.Name = "PUSH_REMOVE"
	case strings.HasPrefix(raw, "RESTART"):
		cmd.Kind = ControlRestart
		cmd.Name = "RESTART"
		cmd.Reason = commandReason(raw, "RESTART")
	case strings.HasPrefix(raw, "HALT"):
		cmd.Kind = ControlHalt
		cmd.Name = "HALT"
		cmd.Reason = commandReason(raw, "HALT")
	case strings.HasPrefix(raw, "EXIT"):
		cmd.Kind = ControlExit
		cmd.Name = "EXIT"
	case strings.HasPrefix(raw, "INFO_PRE"):
		cmd.Kind = ControlInfoPre
		cmd.Name = "INFO_PRE"
		cmd.Reason = commandReason(raw, "INFO_PRE")
	case strings.HasPrefix(raw, "INFO"):
		cmd.Kind = ControlInfo
		cmd.Name = "INFO"
		cmd.Reason = commandReason(raw, "INFO")
	case strings.HasPrefix(raw, "CR_RESPONSE"):
		cmd.Kind = ControlCRResponse
		cmd.Name = "CR_RESPONSE"
		cmd.Reason = commandReason(raw, "CR_RESPONSE")
	case strings.HasPrefix(raw, "AUTH_PENDING"):
		cmd.Kind = ControlAuthPending
		cmd.Name = "AUTH_PENDING"
		cmd.Reason = commandReason(raw, "AUTH_PENDING")
	}
	return cmd
}

// ControlHandler handles one parsed command. Returning a non-nil error aborts
// the session with that error (typed protocol errors are preferred).
type ControlHandler func(ControlCommand) error

// ControlDispatcher maps command kinds to handlers so protocol features can be
// added without growing a monolithic switch.
type ControlDispatcher struct {
	mu       sync.RWMutex
	handlers map[ControlKind]ControlHandler
	fallback ControlHandler
}

func NewControlDispatcher() *ControlDispatcher {
	return &ControlDispatcher{handlers: make(map[ControlKind]ControlHandler)}
}

func (d *ControlDispatcher) Register(kind ControlKind, handler ControlHandler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handlers[kind] = handler
}

func (d *ControlDispatcher) RegisterFallback(handler ControlHandler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fallback = handler
}

func (d *ControlDispatcher) Dispatch(cmd ControlCommand) error {
	d.mu.RLock()
	handler := d.handlers[cmd.Kind]
	if handler == nil {
		handler = d.fallback
	}
	d.mu.RUnlock()
	if handler == nil {
		log.Printf("openvpn: unhandled server control command: %s", cmd.Raw)
		return nil
	}
	return handler(cmd)
}
