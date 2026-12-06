package rendezvousservertest

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestAbruptClientDrop checks that a client closing its TCP connection
// without a close frame, while messages are still being forwarded to it,
// neither crashes the test binary nor leaks the server goroutines.
func TestAbruptClientDrop(t *testing.T) {
	ts := NewServer()
	defer ts.Close()

	for round := 0; round < 10; round++ {
		a := dialTestServer(t, ts)
		request(t, a, map[string]interface{}{"type": "bind", "id": "1", "side": "a", "appid": "x"}, "ack")
		allocated := request(t, a, map[string]interface{}{"type": "allocate", "id": "2"}, "allocated")
		claimed := request(t, a, map[string]interface{}{"type": "claim", "id": "3", "nameplate": allocated["nameplate"]}, "claimed")
		mailbox := claimed["mailbox"]
		request(t, a, map[string]interface{}{"type": "open", "id": "4", "mailbox": mailbox}, "ack")
		request(t, a, map[string]interface{}{"type": "add", "id": "5", "phase": "pake", "body": "aa"}, "ack")

		b := dialTestServer(t, ts)
		request(t, b, map[string]interface{}{"type": "bind", "id": "1", "side": "b", "appid": "x"}, "ack")
		request(t, b, map[string]interface{}{"type": "open", "id": "2", "mailbox": mailbox}, "ack")

		// Queue messages for a, then drop a without the closing handshake
		// while the server is still forwarding them to it.
		const adds = 50
		for i := 0; i < adds; i++ {
			msg := map[string]interface{}{"type": "add", "id": fmt.Sprint(10 + i), "phase": fmt.Sprint(i), "body": "bb"}
			if err := b.WriteJSON(msg); err != nil {
				t.Fatal(err)
			}
		}
		a.Close()
		for acks := 0; acks < adds; {
			var resp map[string]interface{}
			if err := b.ReadJSON(&resp); err != nil {
				t.Fatal(err)
			}
			if resp["type"] == "ack" {
				acks++
			}
		}
		b.Close()
	}

	// Once both clients are gone, every handler and forwarding goroutine
	// must have returned.
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, stacks := serverGoroutines()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d server goroutines still running after all clients disconnected:\n%s", n, stacks)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func dialTestServer(t *testing.T, ts *TestServer) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.DefaultDialer.Dial(ts.WebSocketURL(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var welcome map[string]interface{}
	if err := c.ReadJSON(&welcome); err != nil {
		t.Fatal(err)
	}
	return c
}

// request sends msg and returns the first server message of type want,
// skipping the others (acks and forwarded mailbox messages).
func request(t *testing.T, c *websocket.Conn, msg map[string]interface{}, want string) map[string]interface{} {
	t.Helper()
	if err := c.WriteJSON(msg); err != nil {
		t.Fatal(err)
	}
	for {
		var resp map[string]interface{}
		if err := c.ReadJSON(&resp); err != nil {
			t.Fatalf("waiting for %q after %v: %s", want, msg, err)
		}
		if resp["type"] == "error" {
			t.Fatalf("%v: server error: %v", msg, resp)
		}
		if resp["type"] == want {
			return resp
		}
	}
}

// serverGoroutines returns the number of goroutines running code from
// handleWS, and their stacks.
func serverGoroutines() (int, string) {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var n int
	var stacks []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "(*TestServer).handleWS") {
			n++
			stacks = append(stacks, g)
		}
	}
	return n, strings.Join(stacks, "\n\n")
}
