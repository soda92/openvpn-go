package tlssession

import (
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apex/log"
)

func TestExtractControlCommands(t *testing.T) {
	cmds, rest := extractControlCommands([]byte("PUSH_UPDATE route 1\x00AUTH_FAILED\x00part"))
	want := []string{"PUSH_UPDATE route 1", "AUTH_FAILED"}
	if !reflect.DeepEqual(cmds, want) {
		t.Fatalf("commands = %#v, want %#v", cmds, want)
	}
	if string(rest) != "part" {
		t.Fatalf("rest = %q, want %q", rest, "part")
	}
}

func TestClassifyServerControlMessage(t *testing.T) {
	cases := []struct {
		msg  string
		want serverControlAction
	}{
		{"AUTH_FAILED", serverControlAuthFailed},
		{"AUTH_FAILED,TEMP", serverControlAuthFailed},
		{"RESTART", serverControlReconnect},
		{"RESTART,[N]", serverControlReconnect},
		{"EXIT", serverControlReconnect},
		{"HALT", serverControlHalt},
		{"PUSH_UPDATE route 10.0.0.0 255.0.0.0", serverControlPush},
		{"PUSH_REMOVE route 10.0.0.0", serverControlPush},
		{"INFO,hello", serverControlInfo},
		{"INFO_PRE,hello", serverControlInfo},
		{"AUTH_PENDING,timeout 10", serverControlInfo},
		{"CR_RESPONSE,abc", serverControlInfo},
		{"SOMETHING_ELSE", serverControlUnknown},
	}
	for _, tc := range cases {
		if got := classifyServerControlMessage(tc.msg); got != tc.want {
			t.Errorf("classify(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}
}

func TestHandleServerControlMessageAbortsSession(t *testing.T) {
	cases := []struct {
		name       string
		msg        string
		wantAbort  bool
		wantSubstr string
	}{
		{"auth failed", "AUTH_FAILED,invalid login", true, "authentication failed"},
		{"restart", "RESTART,[N]", true, "server requested reconnect"},
		{"exit", "EXIT", true, "server requested reconnect"},
		{"halt", "HALT", true, "server pushed halt"},
		{"push update", "PUSH_UPDATE route 10.0.0.0 255.0.0.0", false, ""},
		{"info", "INFO,hello", false, ""},
		{"auth pending", "AUTH_PENDING,timeout 10", false, ""},
		{"cr response", "CR_RESPONSE,abc", false, ""},
		{"unknown", "UNKNOWN_COMMAND", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			aborted := make(chan error, 1)
			ws := &workersState{
				logger:         log.Log,
				sessionManager: makeTestingSession(),
				onFatal: func(err error) {
					aborted <- err
				},
			}
			ws.handleServerControlMessage(tc.msg)
			if !tc.wantAbort {
				select {
				case err := <-aborted:
					t.Fatalf("unexpected abort: %v", err)
				default:
				}
				return
			}
			select {
			case err := <-aborted:
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("abort error = %v, want substring %q", err, tc.wantSubstr)
				}
			case <-time.After(time.Second):
				t.Fatal("expected session abort")
			}
		})
	}
}

func TestReadControlMessagesHandlesFragmentedCommands(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()

	aborted := make(chan error, 1)
	ws := &workersState{
		logger:         log.Log,
		sessionManager: makeTestingSession(),
		onFatal: func(err error) {
			aborted <- err
		},
	}
	go ws.readControlMessages(client)

	go func() {
		_, _ = server.Write([]byte("INFO hello"))
		time.Sleep(20 * time.Millisecond)
		_, _ = server.Write([]byte(" world\x00PUSH_UPDATE route 10.0.0.0\x00AUTH_FAILED"))
		time.Sleep(20 * time.Millisecond)
		_, _ = server.Write([]byte(",expired\x00"))
	}()

	select {
	case err := <-aborted:
		if !strings.Contains(err.Error(), "authentication failed") {
			t.Fatalf("abort error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fragmented AUTH_FAILED command was not processed")
	}
}
