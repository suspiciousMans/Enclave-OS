package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildFleetd(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "enclave-fleetd")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// The real binary: make an enrol token on the command line, run the server,
// enrol a box with it, send a heartbeat, queue a lock as the admin and see the
// command come back on the box's next heartbeat. This is the wire protocol the
// Enclave OS agent and the Harness both speak.
func TestFleetdBinaryProtocol(t *testing.T) {
	bin := buildFleetd(t)
	data := t.TempDir()
	tokOut, err := exec.Command(bin, "-data", data, "enroll-token", "acme").Output()
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(tokOut))
	if token == "" {
		t.Fatal("no enroll token printed")
	}

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(bin, "-data", data, "-listen", addr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	base := "http://" + addr
	adminTok := ""
	for i := 0; i < 50 && adminTok == ""; i++ {
		if b, err := os.ReadFile(filepath.Join(data, "admin-token")); err == nil {
			adminTok = strings.TrimSpace(string(b))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if adminTok == "" {
		t.Fatal("admin token never created")
	}

	do := func(method, path, auth string, in any, out any) int {
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		var resp *http.Response
		for i := 0; i < 50; i++ {
			req, _ := http.NewRequest(method, base+path, body)
			req.Header.Set("Content-Type", "application/json")
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			if resp, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}

	var creds struct{ DeviceID, Secret string }
	var raw map[string]string
	if c := do("POST", "/v1/enroll", "", map[string]string{"token": token, "hostname": "box1"}, &raw); c != 200 {
		t.Fatalf("enroll = %d", c)
	}
	creds.DeviceID, creds.Secret = raw["device_id"], raw["secret"]
	if creds.DeviceID == "" || creds.Secret == "" {
		t.Fatalf("enroll reply %v", raw)
	}
	if c := do("POST", "/v1/enroll", "", map[string]string{"token": token, "hostname": "box2"}, nil); c == 200 {
		t.Error("enroll token worked twice")
	}
	auth := "Device " + creds.DeviceID + ":" + creds.Secret
	if c := do("POST", "/v1/heartbeat", "Device "+creds.DeviceID+":wrong", map[string]any{}, nil); c != 401 {
		t.Errorf("wrong secret = %d, want 401", c)
	}
	hb := map[string]any{"hostname": "box1", "client": "acme", "booted_image": "reg/x:1"}
	var want struct {
		Commands []struct{ ID, Action, Message string } `json:"commands"`
	}
	if c := do("POST", "/v1/heartbeat", auth, hb, &want); c != 200 || len(want.Commands) != 0 {
		t.Fatalf("first heartbeat = %d %+v", c, want)
	}
	if c := do("POST", "/admin/devices/"+creds.DeviceID+"/command", "Bearer "+adminTok, map[string]string{"action": "lock", "message": "Call the office."}, nil); c != 200 {
		t.Fatalf("queue lock = %d", c)
	}
	if c := do("GET", "/admin/devices", "", nil, nil); c != 401 {
		t.Errorf("admin without a token = %d, want 401", c)
	}
	do("POST", "/v1/heartbeat", auth, hb, &want)
	if len(want.Commands) != 1 || want.Commands[0].Action != "lock" || want.Commands[0].Message != "Call the office." {
		t.Fatalf("lock not delivered: %+v", want)
	}
	id := want.Commands[0].ID
	hb["acks"] = []map[string]any{{"id": id, "action": "lock", "ok": true, "time": time.Now().UTC().Format(time.RFC3339)}}
	hb["locked"] = true
	want.Commands = nil
	do("POST", "/v1/heartbeat", auth, hb, &want)
	if len(want.Commands) != 0 {
		t.Errorf("acked command sent again: %+v", want)
	}
}
