package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestPairedConsoleFetchSharesArchiveKeys(t *testing.T) {
	const size = 4096
	body := bytes.Repeat([]byte("q"), size)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var from, to int64
		fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to)
		if to >= size || to == 0 {
			to = size - 1
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, size))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(body[from : to+1])
	}))
	defer srv.Close()

	oldArchive := archiveURL
	archiveURL = func(item, file string) string { return srv.URL + "/" + item + "/" + file }
	defer func() { archiveURL = oldArchive }()

	dir, err := os.MkdirTemp("", "omni360helper-keys-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s := newStore(dir, 2, 1<<30)
	q := newPcQueue(s, dir)
	p := &pairing{ID: "abcd1234", Tokens: map[string]string{"console-token": "now"}}
	mux := http.NewServeMux()
	registerHandlers(mux, s, p, q, "dashtok")

	doFetch := func(token, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/fetch?item=item1&file=f1.zip&t="+token, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// An unpaired caller must never be able to plant keys through /fetch.
	unauth := doFetch("wrong-token", "LOW attackerAcc:attackerSec")
	if unauth.Code == http.StatusOK || q.snapshot().KeysSaved {
		t.Fatalf("unpaired /fetch set keys: code=%d saved=%v", unauth.Code, q.snapshot().KeysSaved)
	}

	rec := doFetch("console-token", "LOW consoleAcc:consoleSec")
	if rec.Code != http.StatusOK {
		t.Fatalf("paired /fetch failed: %d %s", rec.Code, rec.Body.String())
	}
	st := q.snapshot()
	if !st.KeysSaved {
		t.Fatalf("keys_saved still false after console fetch")
	}
	if !newPcQueue(s, dir).snapshot().KeysSaved {
		t.Fatal("keys learned from console were not persisted to archiveorg.json")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(dir + string(os.PathSeparator) + "archiveorg.json"); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("archiveorg.json permissions wrong: %v %v", fi, err)
		}
	}

	// Neither status nor queue APIs may leak the keys themselves.
	req := httptest.NewRequest(http.MethodGet, "/api/dash/status?k=dashtok", nil)
	sr := httptest.NewRecorder()
	mux.ServeHTTP(sr, req)
	bodyStr := sr.Body.String()
	if !strings.Contains(bodyStr, `"keys_saved":true`) {
		t.Fatalf("status missing keys_saved=true: %s", bodyStr)
	}
	if strings.Contains(bodyStr, "consoleAcc") || strings.Contains(bodyStr, "consoleSec") {
		t.Fatalf("status leaked archive keys: %s", bodyStr)
	}

	// Bad or incomplete headers after good keys never clobber them.
	for _, bad := range []string{"", "Basic abc", "LOW nocolon", "LOW :sec", "LOW acc:bad space"} {
		q.learnAuthHeader(bad)
	}
	q.mu.Lock()
	got := q.keys
	q.mu.Unlock()
	if got.Access != "consoleAcc" || got.Secret != "consoleSec" {
		t.Fatalf("bad header clobbered keys: %+v", got)
	}

	// A rotated key set on the console replaces the old pair.
	q.learnAuthHeader("LOW consoleAcc2:consoleSec2")
	q2 := newPcQueue(s, dir)
	q2.mu.Lock()
	got2 := q2.keys
	q2.mu.Unlock()
	if got2.Access != "consoleAcc2" || got2.Secret != "consoleSec2" {
		t.Fatalf("rotated keys not saved: %+v", got2)
	}
}

func TestDashPairQRRoutes(t *testing.T) {
	dir := t.TempDir()
	q := newPcQueue(newStore(dir, 2, 1<<30), dir)
	mux := newPcMuxWithDash(q, "loctok", "dashtok123", 36061)

	req := httptest.NewRequest(http.MethodGet, "/qr.png?k=wrong", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("/qr.png without loopback token: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/qr?k=loctok", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "OmniDash") {
		t.Fatalf("/qr page failed: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "dashtok123") {
		t.Fatal("/qr HTML embedded the dash token directly")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("/qr missing CSP header")
	}

	req = httptest.NewRequest(http.MethodGet, "/qr.png?k=loctok&ip=127.0.0.1", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("/qr.png failed: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	img, err := png.Decode(bytes.NewReader(rec.Body.Bytes()))
	if err != nil || img.Bounds().Dx() != 360 || img.Bounds().Dy() != 360 {
		t.Fatalf("/qr.png not a 360x360 PNG: %v %v", img, err)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/pair-info?k=loctok&ip=127.0.0.1", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/pair-info failed: %d", rec.Code)
	}
	var info dashPairInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(info.URI)
	if err != nil || u.Scheme != "omnidash" || u.Host != "pair" {
		t.Fatalf("bad pair URI %q: %v", info.URI, err)
	}
	if u.Query().Get("h") != "127.0.0.1:36061" || u.Query().Get("k") != "dashtok123" {
		t.Fatalf("pair URI params wrong: %v", u.Query())
	}

	// Only local interface IPs may be chosen for the QR host.
	for _, ip := range info.IPs {
		if strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "169.254.") {
			t.Fatalf("unexpected candidate IP %q", ip)
		}
	}
	chosen := pickDashPairIP("203.0.113.99", info.IPs)
	if chosen == "203.0.113.99" {
		t.Fatal("non-local attacker IP accepted for QR host")
	}
}
