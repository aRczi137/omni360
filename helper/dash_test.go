package main

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadDashTokenPersistsAndHonoursOverride(t *testing.T) {
	dir := t.TempDir()
	first := loadDashToken(dir, "")
	if len(first) != 32 {
		t.Fatalf("generated token length = %d, want 32", len(first))
	}
	if again := loadDashToken(dir, ""); again != first {
		t.Fatalf("second load = %q, want %q", again, first)
	}
	if b, err := os.ReadFile(dir + "/dash_token"); err != nil || string(b) != first+"\n" {
		t.Fatalf("dash_token file = %q, %v", b, err)
	}
	if override := loadDashToken(dir, "  fixed  "); override != "fixed" {
		t.Fatalf("override = %q", override)
	}
}

func TestDashStatusAuthAndShape(t *testing.T) {
	p := &pairing{ID: "abcd1234", Tokens: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/dash/status", handleDashStatus(p, nil, "secret"))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, path := range []string{"/api/dash/status", "/api/dash/status?k=wrong"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: HTTP %d, want 401", path, resp.StatusCode)
		}
	}

	resp, err := http.Get(srv.URL + "/api/dash/status?k=secret")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: HTTP %d", resp.StatusCode)
	}
	var got dashStatus
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || got.Helper.ID != "abcd1234" || got.Helper.Version != helperVersion ||
		got.Helper.Protocol != protocol || got.Console.Paired || got.Console.Connected ||
		got.Queue.Total != 0 || got.Queue.Current != nil {
		t.Fatalf("status = %+v", got)
	}

	p.Tokens["console-token"] = "now"
	p.seenAt = time.Now()
	p.seenFrom = "127.0.0.1"
	p.seenProtocol = 2
	p.seenVersion = "0.23.0"
	resp2, err := http.Get(srv.URL + "/api/dash/status?k=secret")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var online dashStatus
	if err := json.NewDecoder(resp2.Body).Decode(&online); err != nil {
		t.Fatal(err)
	}
	if !online.Console.Paired || !online.Console.Connected ||
		online.Console.Address != "127.0.0.1" || online.Console.Version != "0.23.0" ||
		online.Console.Protocol != 2 {
		t.Fatalf("online console = %+v", online.Console)
	}
}

func TestDashHelloTelemetryIsStoredOnlyForPairedConsole(t *testing.T) {
	p := &pairing{ID: "abcd1234", Tokens: map[string]string{"console-token": "now"}}
	hello := "/hello?p=2&v=0.23.0&t=console-token&mem_free=310&mem_total=512&temp_cpu=58&temp_gpu=51&temp_mem=49&temp_case=41"

	// A stranger's check-in must not overwrite the paired console's telemetry.
	unnamed := httptest.NewRequest(http.MethodGet, strings.Replace(hello, "console-token", "wrong", 1), nil)
	if p.allowed(unnamed) {
		t.Fatal("unpaired /hello was allowed")
	}
	if st := p.consoleStatus(); st.Memory != nil || st.Temps != nil || st.Connected {
		t.Fatalf("unpaired telemetry leaked: %+v", st)
	}

	req := httptest.NewRequest(http.MethodGet, hello, nil)
	if !p.allowed(req) {
		t.Fatal("paired /hello was refused")
	}
	st := p.consoleStatus()
	if !st.Connected || st.Memory == nil || st.Memory.FreeMB != 310 || st.Memory.TotalMB != 512 {
		t.Fatalf("memory = %+v", st.Memory)
	}
	if st.Temps == nil || st.Temps.CPU != 58 || st.Temps.GPU != 51 || st.Temps.Mem != 49 || st.Temps.Case != 41 {
		t.Fatalf("temps = %+v", st.Temps)
	}

	// A later check-in without telemetry clears old readings.
	bare := httptest.NewRequest(http.MethodGet, "/hello?p=2&v=0.23.0&t=console-token", nil)
	if !p.allowed(bare) {
		t.Fatal("paired bare /hello was refused")
	}
	if st := p.consoleStatus(); st.Memory != nil || st.Temps != nil {
		t.Fatalf("stale telemetry kept: %+v", st)
	}

	// Out-of-range numbers are ignored rather than shown.
	bad := httptest.NewRequest(http.MethodGet, "/hello?t=console-token&mem_free=600&mem_total=512&temp_cpu=999&temp_gpu=-5", nil)
	p.allowed(bad)
	if st := p.consoleStatus(); st.Memory != nil || st.Temps != nil {
		t.Fatalf("bad telemetry accepted: %+v", st)
	}

	// Once the console's check-in is stale, telemetry is hidden too.
	p.seenAt = time.Now().Add(-time.Minute)
	p.seenFrom = "192.168.1.50"
	p.seenMemory = &dashMemory{FreeMB: 1, TotalMB: 2}
	if st := p.consoleStatus(); st.Connected || st.Memory != nil || st.Temps != nil {
		t.Fatalf("stale console still showed telemetry: %+v", st)
	}
}

func TestDashTitleKeepsConsoleOnlineWithoutCheckIn(t *testing.T) {
	p := &pairing{ID: "abcd1234", Tokens: map[string]string{"console-token": "now"}}
	p.seenAt = time.Now().Add(-time.Minute)
	p.seenFrom = "192.168.1.50"
	p.seenMemory = &dashMemory{FreeMB: 1, TotalMB: 2}

	probe := &titleProbe{port: "730", fetch: func(addr string, timeout time.Duration) (string, error) {
		if addr != "192.168.1.50:730" {
			t.Fatalf("addr = %q", addr)
		}
		return "Halo 3", nil
	}}
	st := dashConsoleWithTitle(p, probe)
	if !st.Connected || st.Title != "Halo 3" || st.Address != "192.168.1.50" {
		t.Fatalf("online console = %+v", st)
	}
	if st.Memory != nil || st.Temps != nil {
		t.Fatalf("stale telemetry shown: %+v", st)
	}

	offline := &titleProbe{port: "730", fetch: func(string, time.Duration) (string, error) {
		return "", os.ErrDeadlineExceeded
	}}
	st = dashConsoleWithTitle(p, offline)
	if st.Connected || st.Title != "" {
		t.Fatalf("unreachable console = %+v", st)
	}
}

func TestSummarizeDashQueue(t *testing.T) {
	empty := summarizeDashQueue(pcState{Jobs: []pcJobState{}})
	if empty != (dashQueueStatus{}) {
		t.Fatalf("empty = %+v", empty)
	}
	st := pcState{Jobs: []pcJobState{
		{Name: "Halo 3", Item: "halo3", File: "halo3.zip", State: "ready", Size: 10, Have: 10},
		{Name: "Castle Crashers", Item: "cc", File: "cc.zip", State: "downloading", Size: 200, Have: 50},
		{Name: "CastleStorm", Item: "cs", File: "cs.zip", State: "waiting"},
		{Name: "Broken", Item: "b", File: "b.zip", State: "failed"},
		{Name: "Gone", Item: "g", File: "g.zip", State: "missing"},
		{Name: "Served", Item: "s", File: "s.zip", State: "xbox", Size: 80, Have: 20},
	}}
	got := summarizeDashQueue(st)
	if got.Total != 6 || got.Ready != 1 || got.Downloading != 1 || got.Waiting != 1 ||
		got.Failed != 1 || got.Missing != 1 || got.Xbox != 1 {
		t.Fatalf("counts = %+v", got)
	}
	if got.Current == nil || got.Current.Name != "Castle Crashers" ||
		got.Current.File != "cc.zip" || got.Current.Size != 200 || got.Current.Have != 50 ||
		got.Current.State != "downloading" {
		t.Fatalf("current = %+v", got.Current)
	}

	idle := summarizeDashQueue(pcState{Jobs: []pcJobState{{Name: "CastleStorm", State: "waiting"}}})
	if idle.Current != nil || idle.Waiting != 1 {
		t.Fatalf("idle queue = %+v", idle)
	}
}

func TestFetchXbeTitleFromXbdmReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotCmd := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		cmd, _ := bufio.NewReader(c).ReadString('\n')
		gotCmd <- strings.TrimSpace(cmd)
		c.Write([]byte("201- connected\r\n202- multiline response follows\r\n" +
			"timestamp=0x12345678\r\nchecksum=0xABCDEF01\r\nname=\"Halo 3\"\r\n.\r\n"))
	}()

	title, err := fetchXbeTitle(ln.Addr().String(), time.Second)
	if err != nil || title != "Halo 3" {
		t.Fatalf("title = %q, %v", title, err)
	}
	if cmd := <-gotCmd; cmd != "xbeinfo RUNNING" {
		t.Fatalf("command = %q", cmd)
	}
}

func TestFetchXbeTitleRejectsMissingName(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		bufio.NewReader(c).ReadString('\n')
		c.Write([]byte("201- connected\r\n202- multiline response follows\r\n.\r\n"))
	}()
	if title, err := fetchXbeTitle(ln.Addr().String(), time.Second); err == nil || title != "" {
		t.Fatalf("missing name accepted: %q, %v", title, err)
	}
}

func TestTitleProbeCachesAndRecovers(t *testing.T) {
	calls := 0
	fail := true
	probe := &titleProbe{
		port: "730",
		fetch: func(addr string, timeout time.Duration) (string, error) {
			calls++
			if addr != "10.0.0.5:730" {
				t.Fatalf("addr = %q", addr)
			}
			if fail {
				return "", os.ErrDeadlineExceeded
			}
			return "Halo 3", nil
		},
	}
	if got := probe.current("10.0.0.5"); got != "" {
		t.Fatalf("failed lookup = %q", got)
	}
	probe.current("10.0.0.5")
	if calls != 1 {
		t.Fatalf("failed lookup was not cached, calls = %d", calls)
	}

	// After the cache window expires, a working console is picked up.
	probe.mu.Lock()
	probe.checked = time.Now().Add(-time.Minute)
	probe.mu.Unlock()
	fail = false
	if got := probe.current("10.0.0.5"); got != "Halo 3" {
		t.Fatalf("recovered lookup = %q", got)
	}
	probe.current("10.0.0.5")
	if calls != 2 {
		t.Fatalf("successful lookup was not cached, calls = %d", calls)
	}
	if got := probe.current(""); got != "" {
		t.Fatalf("empty host = %q", got)
	}
}
