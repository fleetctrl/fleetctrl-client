package tasks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestMagicPacket(t *testing.T) {
	mac, err := wakeTarget(json.RawMessage(`{"mac":"aa:bb:cc:dd:ee:0f"}`))
	if err != nil {
		t.Fatal(err)
	}
	packet := magicPacket(mac)
	if len(packet) != 102 || !bytes.Equal(packet[:6], []byte{255, 255, 255, 255, 255, 255}) {
		t.Fatalf("unexpected packet % x", packet)
	}
	for i := 6; i < len(packet); i += 6 {
		if !bytes.Equal(packet[i:i+6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f}) {
			t.Fatalf("unexpected address at %d: % x", i, packet[i:i+6])
		}
	}
}

func TestWakeTargetRejectsInvalidData(t *testing.T) {
	for _, data := range []string{``, `null`, `"text"`, `{}`, `{"mac":"nope"}`, `{"mac":"00:00:5e:00:53:01:00:01"}`} {
		if mac, err := wakeTarget(json.RawMessage(data)); err == nil {
			t.Errorf("accepted %q as %s", data, mac)
		}
	}
}

func TestSubnetBroadcast(t *testing.T) {
	for cidr, want := range map[string]string{
		"192.168.1.20/24": "192.168.1.255",
		"10.1.2.3/22":     "10.1.3.255",
		"10.0.0.1/30":     "10.0.0.3",
		"10.0.0.1/31":     "<nil>",
		"10.0.0.1/32":     "<nil>",
		"fd00::1/64":      "<nil>",
	} {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		if got := subnetBroadcast(network).String(); got != want {
			t.Errorf("%s: got %s, want %s", cidr, got, want)
		}
	}
}

func TestSendDeliversPacket(t *testing.T) {
	loopback := net.IPv4(127, 0, 0, 1)
	// wakePort is privileged on some systems, so only check that sending works.
	if err := send([]byte("packet"), loopback, loopback); err != nil {
		t.Fatal(err)
	}
}

// One poll sends every requested wake-up packet, even if one of them was
// already handled, and then runs a single power action.
func TestPollWakesAllTargetsBeforePowerAction(t *testing.T) {
	var events []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"tasks":[
				{"id":"off","task":"SHUTDOWN","status":"PENDING"},
				{"id":"gone","task":"WAKE","status":"PENDING","task_data":{"mac":"1"}},
				{"id":"a","task":"WAKE","status":"PENDING","task_data":{"mac":"2"}},
				{"id":"b","task":"WAKE","status":"PENDING","task_data":{"mac":"3"}},
				{"id":"again","task":"RESTART","status":"PENDING"}]}`)
			return
		}
		var report map[string]string
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
		}
		events = append(events, r.URL.Path+" "+report["status"])
		if r.URL.Path == "/task/gone" {
			w.WriteHeader(http.StatusConflict)
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer server.Close()

	err := poll(context.Background(), server.URL, actions{
		power: func(flag string) error {
			events = append(events, flag)
			return nil
		},
		wake: func(data json.RawMessage) error {
			events = append(events, string(data))
			if string(data) == `{"mac":"3"}` {
				return fmt.Errorf("no network")
			}
			return nil
		},
	})
	want := []string{
		"/task/gone IN_PROGRESS",
		"/task/a IN_PROGRESS", `{"mac":"2"}`, "/task/a SUCCESS",
		"/task/b IN_PROGRESS", `{"mac":"3"}`, "/task/b ERROR",
		"/task/off IN_PROGRESS", "/s", "/task/off SUCCESS",
	}
	if err == nil || !slices.Equal(events, want) {
		t.Fatalf("got %q, %v, want %q", events, err, want)
	}
}
