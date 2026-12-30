package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeReleaseServer struct {
	apk       []byte
	sig       []byte
	manifest  dashApkManifest
	tag       string
	notes     string
	apiHits   atomic.Int32
	apkHits   atomic.Int32
	tamperApk atomic.Bool
	srv       *httptest.Server
}

func newFakeReleaseServer(t *testing.T, key *ecdsa.PrivateKey, apk []byte, versionName string, versionCode int64) *fakeReleaseServer {
	t.Helper()
	sum := sha256.Sum256(apk)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeReleaseServer{
		apk:   apk,
		sig:   sig,
		tag:   "v" + versionName,
		notes: "Notes dla wersji " + versionName,
		manifest: dashApkManifest{
			AppVersionName: versionName,
			AppVersionCode: versionCode,
			HelperVersion:  "1.3.1",
			ApkFile:        dashApkAsset,
			ApkSize:        int64(len(apk)),
			ApkSHA256:      hex.EncodeToString(sum[:]),
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		f.apiHits.Add(1)
		base := "http://" + r.Host
		resp := map[string]any{
			"tag_name": f.tag,
			"body":     f.notes,
			"assets": []map[string]string{
				{"name": dashApkAsset, "browser_download_url": base + "/dl/OmniDash.apk"},
				{"name": dashApkAsset + ".sig", "browser_download_url": base + "/dl/OmniDash.apk.sig"},
				{"name": dashApkManifestAsset, "browser_download_url": base + "/dl/omnidash-release.json"},
				{"name": "Omni360Helper.exe", "browser_download_url": base + "/dl/Omni360Helper.exe"},
				{"name": "Omni360Helper.exe.sig", "browser_download_url": base + "/dl/Omni360Helper.exe.sig"},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/dl/OmniDash.apk", func(w http.ResponseWriter, r *http.Request) {
		f.apkHits.Add(1)
		if f.tamperApk.Load() {
			tampered := append([]byte{}, f.apk...)
			tampered[0] ^= 0xFF
			_, _ = w.Write(tampered)
			return
		}
		_, _ = w.Write(f.apk)
	})
	mux.HandleFunc("/dl/OmniDash.apk.sig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(f.sig)
	})
	mux.HandleFunc("/dl/omnidash-release.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(f.manifest)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func useTestUpdateKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	saved := updatePublicKey
	t.Cleanup(func() { updatePublicKey = saved })
	var raw [65]byte
	raw[0] = 4
	key.PublicKey.X.FillBytes(raw[1:33])
	key.PublicKey.Y.FillBytes(raw[33:65])
	copy(updatePublicKey[:], raw[:])
	return key, raw[:]
}

func waitDashSettled(t *testing.T, d *dashUpdater) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st := d.snapshot(1)
		if !st.CheckingMeta && !st.ApkDownloading {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("dashUpdater did not settle within 8s")
}

func TestDashUpdateFetchVerifyServeAndPersist(t *testing.T) {
	key, _ := useTestUpdateKey(t)
	apk := bytes.Repeat([]byte("PK\x03\x04fake-apk-"), 20000) // 260 KB
	gh := newFakeReleaseServer(t, key, apk, "0.2.1", 3)

	dir := t.TempDir()
	d := newDashUpdater(dir)
	d.latestURL = gh.srv.URL + "/releases/latest"

	mux := http.NewServeMux()
	registerDashUpdateRoutesWith(mux, "tok123", d)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. Status before fetching never serves an APK.
	r, err := http.Get(srv.URL + "/api/dash/update/apk?k=tok123")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("not ready status = %d, want 409", r.StatusCode)
	}

	// 2. Ask helper to check GitHub and fetch APK for phone versionCode 2.
	r, err = http.Get(srv.URL + "/api/dash/update?k=tok123&vc=2&check=1&fetch=1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	var st0 dashUpdateStatus
	if err := json.Unmarshal(b, &st0); err != nil {
		t.Fatalf("decode status: %v (%s)", err, string(b))
	}

	waitDashSettled(t, d)
	st := d.snapshot(2)
	if !st.ApkReady || !st.UpdateAvailable || st.VersionCode != 3 || st.VersionName != "0.2.1" {
		t.Fatalf("expected ready update 0.2.1 available, got %+v", st)
	}
	if st.ApkErrorCode != "" || st.MetaErrorCode != "" {
		t.Fatalf("unexpected errors: %+v", st)
	}

	// 3. Phone at versionCode 3 sees no update available.
	stSame := d.snapshot(3)
	if stSame.UpdateAvailable {
		t.Fatal("same versionCode must not report update available")
	}
	stNewerPhone := d.snapshot(4)
	if stNewerPhone.UpdateAvailable {
		t.Fatal("higher versionCode on phone must not report update available")
	}

	// 4. Download APK endpoint streams exact bytes with APK content type.
	r, err = http.Get(srv.URL + "/api/dash/update/apk?k=tok123")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !bytes.Equal(got, apk) {
		t.Fatalf("apk download mismatch: status %d len %d want %d", r.StatusCode, len(got), len(apk))
	}
	if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "android.package-archive") {
		t.Fatalf("Content-Type = %q", ct)
	}

	// 5. Method guard on /api/dash/update (POST -> 405).
	r, err = http.Post(srv.URL+"/api/dash/update?k=tok123", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST update = %d, want 405", r.StatusCode)
	}

	// 6. Helper restart: new dashUpdater on same dataDir serves verified APK from disk
	//    without contacting GitHub.
	hitsBefore := gh.apiHits.Load()
	d2 := newDashUpdater(dir)
	d2.latestURL = gh.srv.URL + "/releases/latest"
	st2 := d2.snapshot(2)
	if !st2.ApkReady || st2.VersionCode != 3 || st2.SHA256 != st.SHA256 {
		t.Fatalf("persisted ready APK lost after restart: %+v", st2)
	}
	// Non-forced trigger within 10 min cache window with meta==nil DOES fetch meta once,
	// but must not re-download APK since readyCode == meta.AppVersionCode.
	d2.trigger(false, true, 2)
	waitDashSettled(t, d2)
	if gh.apkHits.Load() != 1 {
		t.Fatalf("APK re-downloaded after restart (%d apk hits, want 1)", gh.apkHits.Load())
	}
	if gh.apiHits.Load() < hitsBefore+1 {
		t.Fatalf("expected one meta refresh after restart, got %d -> %d", hitsBefore, gh.apiHits.Load())
	}

	// 7. Polling status repeatedly doesn't spam GitHub API (cached metadata).
	for i := 0; i < 5; i++ {
		d.trigger(true, false, 2) // forced but within 30s min gap
	}
	time.Sleep(100 * time.Millisecond)
	if gh.apiHits.Load() != hitsBefore+1 {
		t.Fatalf("forced checks bypassed rate limit: apiHits=%d want %d", gh.apiHits.Load(), hitsBefore+1)
	}
}

func TestDashUpdateRejectsBadSignatureAndBadHash(t *testing.T) {
	key, _ := useTestUpdateKey(t)
	apk := []byte("good apk payload for signature test")
	gh := newFakeReleaseServer(t, key, apk, "0.3.0", 5)

	// Case A: APK bytes tampered on the wire so ECDSA signature fails.
	gh.tamperApk.Store(true)
	d := newDashUpdater(t.TempDir())
	d.latestURL = gh.srv.URL + "/releases/latest"
	d.trigger(true, true, 1)
	waitDashSettled(t, d)
	st := d.snapshot(1)
	if st.ApkReady || st.ApkErrorCode != "sig" {
		t.Fatalf("tampered APK must fail signature check: %+v", st)
	}
	mux := http.NewServeMux()
	registerDashUpdateRoutesWith(mux, "tok", d)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r, _ := http.Get(srv.URL + "/api/dash/update/apk?k=tok")
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("unverified APK served: status %d", r.StatusCode)
	}

	// Case B: signature valid, but manifest SHA-256 does not match APK.
	gh.tamperApk.Store(false)
	gh.manifest.ApkSHA256 = strings.Repeat("0", 64)
	// Serve modified manifest from a wrapper server to keep Release JSON consistent.
	var baseURL string
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			fmt.Fprintf(w, `{"tag_name":"v0.3.0","body":"","assets":[{"name":"OmniDash.apk","browser_download_url":"%s/apk"},{"name":"OmniDash.apk.sig","browser_download_url":"%s/sig"},{"name":"omnidash-release.json","browser_download_url":"%s/manifest"}]}`,
				baseURL, baseURL, baseURL)
		case "/apk":
			_, _ = w.Write(apk)
		case "/sig":
			_, _ = w.Write(gh.sig)
		case "/manifest":
			_ = json.NewEncoder(w).Encode(gh.manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv2.Close()
	baseURL = srv2.URL

	d2 := newDashUpdater(t.TempDir())
	d2.latestURL = srv2.URL + "/latest"
	d2.trigger(true, true, 1)
	waitDashSettled(t, d2)
	st2 := d2.snapshot(1)
	if st2.ApkReady || st2.ApkErrorCode != "sha" {
		t.Fatalf("SHA-256 mismatch must reject APK: %+v", st2)
	}
}

func TestDashUpdateNeverTouchesStockJustGillinRepo(t *testing.T) {
	if !strings.Contains(latestReleaseURL, "api.github.com/repos/aRczi137/omnidash/releases/latest") || strings.Contains(latestReleaseURL, "JustGillin") {
		t.Fatalf("helper updater points at %s - must use OmniDash releases, not stock", latestReleaseURL)
	}
}

func TestDashHelperSelfUpdateRouteGuardsAndBusy(t *testing.T) {
	u := newUpdater()
	u.busy = true // pretend an update is already running so no network/disk work happens
	mux := http.NewServeMux()
	registerDashHelperUpdateRoute(mux, "tok", u, &app{})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Wrong token -> 401, GET -> 405, POST with token -> 200 started:false.
	r, _ := http.Post(srv.URL+"/api/dash/update/helper?k=bad", "application/json", strings.NewReader("{}"))
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token status %d, want 401", r.StatusCode)
	}
	r, _ = http.Get(srv.URL + "/api/dash/update/helper?k=tok")
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET helper update status %d, want 405", r.StatusCode)
	}
	r, _ = http.Post(srv.URL+"/api/dash/update/helper?k=tok", "application/json", strings.NewReader("{}"))
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !strings.Contains(string(b), `"started":false`) || !strings.Contains(string(b), `"ok":true`) {
		t.Fatalf("busy helper response unexpected: %d %s", r.StatusCode, string(b))
	}
}
