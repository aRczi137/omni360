package main

// OmniDash phone updates through the PC helper (LAN HTTP, token-protected):
//
//   GET /api/dash/update?k=TOKEN&vc=<phone versionCode>&check=0|1&fetch=0|1
//       Non-blocking status of the newest GitHub release on aRczi137/omnidash
//       and of the verified APK already downloaded on the PC. Never blocks
//       on GitHub network I/O: triggers background work and answers at once.
//   GET /api/dash/update/apk?k=TOKEN
//       Streams the signature-verified APK from dataDir/dash_updates to the
//       phone. Never serves a file whose ECDSA .sig or SHA-256 didn't match.
//
// GitHub asset URLs and archive.org keys are never returned to the phone.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dashApkManifestAsset = "omnidash-release.json"
	dashApkAsset         = "OmniDash.apk"

	dashAutoMetaMaxAge  = 10 * time.Minute
	dashForceMetaMinGap = 30 * time.Second
	dashMaxApkBytes     = 256 << 20 // 256 MiB ceiling for an APK download
	dashMaxNotesRunes   = 1200
)

// dashApkManifest is omniDash-release.json attached to every OmniDash release
// (written by scripts/release_dash.py).
type dashApkManifest struct {
	AppVersionName string `json:"app_version_name"`
	AppVersionCode int64  `json:"app_version_code"`
	HelperVersion  string `json:"helper_version"`
	ApkFile        string `json:"apk_file"`
	ApkSize        int64  `json:"apk_size"`
	ApkSHA256      string `json:"apk_sha256"`
}

// dashReadyMeta is ready.json next to the verified APK on the PC's disk.
type dashReadyMeta struct {
	VersionCode int64  `json:"version_code"`
	VersionName string `json:"version_name"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	Tag         string `json:"tag"`
}

type dashUpdateStatus struct {
	OK              bool   `json:"ok"`
	HelperVersion   string `json:"helper_version"`
	HelperLatest    string `json:"helper_latest"`
	VersionCode     int64  `json:"version_code"`
	VersionName     string `json:"version_name"`
	Tag             string `json:"tag"`
	Notes           string `json:"notes"`
	Size            int64  `json:"size"`
	SHA256          string `json:"sha256"`
	UpdateAvailable bool   `json:"update_available"`
	ApkReady        bool   `json:"apk_ready"`
	ApkDownloading  bool   `json:"apk_downloading"`
	CheckingMeta    bool   `json:"checking_meta"`
	ApkErrorCode    string `json:"apk_error_code"`
	MetaErrorCode   string `json:"meta_error_code"`
}

type dashUpdater struct {
	mu        sync.Mutex
	dir       string
	latestURL string // overridable in tests
	httpAPI   *http.Client
	httpDL    *http.Client

	lastMetaAttempt time.Time
	meta            *dashApkManifest
	urls            map[string]string
	tag             string
	notes           string
	checkingMeta    bool
	metaErrCode     string

	downloading bool
	apkErrCode  string
	apkReady    bool // verified APK present on disk
	readyCode   int64
	readyName   string
	readySize   int64
	readySHA    string
	readyTag    string
	readyPath   string // versioned filename inside dir
}

func newDashUpdater(dataDir string) *dashUpdater {
	dir := filepath.Join(dataDir, "dash_updates")
	_ = os.MkdirAll(dir, 0o755)
	d := &dashUpdater{
		dir:       dir,
		latestURL: latestReleaseURL,
		httpAPI:   &http.Client{Timeout: 20 * time.Second},
		httpDL:    &http.Client{Timeout: 10 * time.Minute},
	}
	d.loadReadyFromDisk()
	return d
}

func sha256FileHex(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// apkPathLocked returns the path of the verified on-disk APK, or "".
func (d *dashUpdater) apkPathLocked() string {
	if !d.apkReady || d.readyPath == "" {
		return ""
	}
	clean := filepath.Base(d.readyPath)
	if clean != d.readyPath || !strings.HasPrefix(clean, "OmniDash-") || !strings.HasSuffix(clean, ".apk") {
		return ""
	}
	return filepath.Join(d.dir, clean)
}

func (d *dashUpdater) loadReadyFromDisk() {
	b, err := os.ReadFile(filepath.Join(d.dir, "ready.json"))
	if err != nil || len(b) > 8192 {
		return
	}
	var m dashReadyMeta
	if json.Unmarshal(b, &m) != nil || m.VersionCode <= 0 || m.Size <= 0 || len(m.SHA256) != 64 {
		return
	}
	path := filepath.Join(d.dir, fmt.Sprintf("OmniDash-%d.apk", m.VersionCode))
	sum, n, err := sha256FileHex(path)
	if err != nil || n != m.Size || !strings.EqualFold(sum, m.SHA256) {
		_ = os.Remove(path)
		_ = os.Remove(filepath.Join(d.dir, "ready.json"))
		return
	}
	d.apkReady = true
	d.readyCode = m.VersionCode
	d.readyName = m.VersionName
	d.readySize = m.Size
	d.readySHA = strings.ToLower(m.SHA256)
	d.readyTag = m.Tag
	d.readyPath = filepath.Base(path)
	d.cleanupOldApksLocked(d.readyPath)
}

// cleanupOldApksLocked removes older APK files (ignoring Windows locks on files
// a phone may still be reading).
func (d *dashUpdater) cleanupOldApksLocked(keep string) {
	ents, err := os.ReadDir(d.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, "OmniDash-") && strings.HasSuffix(name, ".apk") && name != keep {
			_ = os.Remove(filepath.Join(d.dir, name))
		}
	}
}

// trigger schedules non-blocking background work. fetch=true means the caller
// wants the newer APK downloaded to the PC if not already there.
func (d *dashUpdater) trigger(checkForce bool, fetch bool, curCode int64) {
	d.mu.Lock()
	defer d.mu.Unlock()

	needMeta := d.meta == nil || time.Since(d.lastMetaAttempt) >= dashAutoMetaMaxAge
	if checkForce && time.Since(d.lastMetaAttempt) >= dashForceMetaMinGap {
		needMeta = true
	}
	if needMeta && !d.checkingMeta {
		d.checkingMeta = true
		d.lastMetaAttempt = time.Now()
		go d.fetchMetaWorker(fetch, curCode)
		return
	}
	if fetch && !d.checkingMeta {
		d.startApkDownloadLocked(curCode)
	}
}

func (d *dashUpdater) getBytes(url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "OmniDash-Helper/"+helperVersion)
	if strings.HasSuffix(url, "/releases/latest") || strings.Contains(url, "api.github.com") {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := d.httpAPI.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, errors.New("response too large")
	}
	return b, nil
}

func shortNetCode(err error) string {
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "http 4") || strings.Contains(msg, "http 5") {
		return "http"
	}
	return "offline"
}

func (d *dashUpdater) fetchMetaWorker(fetch bool, curCode int64) {
	b, err := d.getBytes(d.latestURL, 2<<20)
	var metaErr string
	if err != nil {
		metaErr = shortNetCode(err)
	}

	var meta *dashApkManifest
	var urls map[string]string
	var tag, notes string

	if metaErr == "" {
		var rel struct {
			TagName string `json:"tag_name"`
			Body    string `json:"body"`
			Draft   bool   `json:"draft"`
			Assets  []struct {
				Name string `json:"name"`
				URL  string `json:"browser_download_url"`
			} `json:"assets"`
		}
		if json.Unmarshal(b, &rel) != nil || rel.Draft {
			metaErr = "http"
		} else {
			urls = map[string]string{}
			for _, a := range rel.Assets {
				if a.URL != "" {
					urls[a.Name] = a.URL
				}
			}
			if urls[dashApkAsset] == "" || urls[dashApkAsset+".sig"] == "" || urls[dashApkManifestAsset] == "" {
				// Release without Android assets (e.g. console-only release): not an OmniDash app release.
				metaErr = "no_assets"
			} else {
				mb, merr := d.getBytes(urls[dashApkManifestAsset], 65536)
				var m dashApkManifest
				if merr != nil || json.Unmarshal(mb, &m) != nil || m.AppVersionCode <= 0 || m.AppVersionName == "" || m.ApkSize <= 0 || len(m.ApkSHA256) != 64 {
					if merr != nil {
						metaErr = shortNetCode(merr)
					} else {
						metaErr = "bad_manifest"
					}
				} else {
					m.ApkSHA256 = strings.ToLower(strings.TrimSpace(m.ApkSHA256))
					meta = &m
					tag = rel.TagName
					notes = clipRunes(strings.TrimSpace(rel.Body), dashMaxNotesRunes)
				}
			}
		}
	}

	d.mu.Lock()
	if metaErr != "" {
		d.metaErrCode = metaErr
	} else {
		d.meta = meta
		d.urls = urls
		d.tag = tag
		d.notes = notes
		d.metaErrCode = ""
	}
	d.checkingMeta = false
	if fetch && metaErr == "" {
		d.startApkDownloadLocked(curCode)
	}
	d.mu.Unlock()
}

func clipRunes(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

// startApkDownloadLocked starts downloading the newer APK to the PC if needed.
// Call with d.mu held.
func (d *dashUpdater) startApkDownloadLocked(curCode int64) {
	if d.meta == nil || d.downloading {
		return
	}
	if d.meta.AppVersionCode <= curCode {
		return // phone is already at or above this version
	}
	if d.apkReady && d.readyCode == d.meta.AppVersionCode {
		if p := d.apkPathLocked(); p != "" {
			if st, err := os.Stat(p); err == nil && st.Size() == d.readySize {
				return // exact APK already downloaded and verified on PC
			}
		}
		d.apkReady = false
	}
	m := *d.meta
	tag := d.tag
	urls := map[string]string{}
	for k, v := range d.urls {
		urls[k] = v
	}
	d.downloading = true
	d.apkErrCode = ""
	go d.downloadApkWorker(m, tag, urls)
}

func (d *dashUpdater) downloadApkWorker(m dashApkManifest, tag string, urls map[string]string) {
	errCode := ""
	defer func() {
		d.mu.Lock()
		d.downloading = false
		d.apkErrCode = errCode
		d.mu.Unlock()
	}()

	apkURL := urls[dashApkAsset]
	sigURL := urls[dashApkAsset+".sig"]
	if apkURL == "" || sigURL == "" {
		errCode = "no_assets"
		return
	}
	sig, err := d.getBytes(sigURL, 4096)
	if err != nil {
		errCode = shortNetCode(err)
		return
	}

	partPath := filepath.Join(d.dir, fmt.Sprintf("OmniDash-%d.apk.part", m.AppVersionCode))
	_ = os.Remove(partPath)

	// Use httpDL (long timeout) for the multi-megabyte file itself.
	req, err := http.NewRequest(http.MethodGet, apkURL, nil)
	if err != nil {
		errCode = "offline"
		return
	}
	req.Header.Set("User-Agent", "OmniDash-Helper/"+helperVersion)
	resp, err := d.httpDL.Do(req)
	if err != nil {
		errCode = "offline"
		return
	}
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		resp.Body.Close()
		errCode = "io"
		return
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, dashMaxApkBytes+1))
	resp.Body.Close()
	closeErr := f.Close()
	if resp.StatusCode != http.StatusOK {
		_ = os.Remove(partPath)
		errCode = "http"
		return
	}
	if copyErr != nil || closeErr != nil || n <= 0 || n > dashMaxApkBytes || (m.ApkSize > 0 && n != m.ApkSize) {
		_ = os.Remove(partPath)
		errCode = "io"
		return
	}

	// 1. ECDSA signature over SHA-256 of the downloaded file, same scheme as update.go.
	if err := verifySignature(partPath, sig); err != nil {
		_ = os.Remove(partPath)
		errCode = "sig"
		log.Printf("OmniDash.apk download rejected: signature mismatch")
		return
	}
	// 2. SHA-256 and size pinned in the signed manifest? Manifest itself comes over
	//    HTTPS from GitHub; verify its hash against the downloaded APK as well.
	sum, gotSize, err := sha256FileHex(partPath)
	if err != nil || gotSize != m.ApkSize || !strings.EqualFold(sum, m.ApkSHA256) {
		_ = os.Remove(partPath)
		errCode = "sha"
		return
	}

	finalName := fmt.Sprintf("OmniDash-%d.apk", m.AppVersionCode)
	finalPath := filepath.Join(d.dir, finalName)
	_ = os.Remove(finalPath)
	if err := os.Rename(partPath, finalPath); err != nil {
		_ = os.Remove(partPath)
		errCode = "io"
		return
	}

	rm := dashReadyMeta{VersionCode: m.AppVersionCode, VersionName: m.AppVersionName, Size: n, SHA256: strings.ToLower(sum), Tag: tag}
	rb, err := json.Marshal(rm)
	if err != nil {
		errCode = "io"
		return
	}
	tmpReady := filepath.Join(d.dir, "ready.json.tmp")
	if os.WriteFile(tmpReady, rb, 0o600) != nil {
		errCode = "io"
		return
	}
	readyPathJSON := filepath.Join(d.dir, "ready.json")
	_ = os.Remove(readyPathJSON)
	if err := os.Rename(tmpReady, readyPathJSON); err != nil {
		_ = os.Remove(tmpReady)
		errCode = "io"
		return
	}

	d.mu.Lock()
	d.apkReady = true
	d.readyCode = m.AppVersionCode
	d.readyName = m.AppVersionName
	d.readySize = n
	d.readySHA = strings.ToLower(sum)
	d.readyTag = tag
	d.readyPath = finalName
	d.cleanupOldApksLocked(finalName)
	d.mu.Unlock()
	log.Printf("OmniDash.apk %s (%d) verified on PC and ready for phones", m.AppVersionName, m.AppVersionCode)
}

// snapshot builds one consistent status under a single lock.
func (d *dashUpdater) snapshot(curCode int64) dashUpdateStatus {
	d.mu.Lock()
	defer d.mu.Unlock()

	out := dashUpdateStatus{
		OK:             true,
		HelperVersion:  helperVersion,
		HelperLatest:   helperVersion,
		ApkDownloading: d.downloading,
		CheckingMeta:   d.checkingMeta,
		ApkErrorCode:   d.apkErrCode,
		MetaErrorCode:  d.metaErrCode,
	}

	// On-disk ready APK is usable immediately, even if GitHub can't be reached now.
	readyUsable := false
	if p := d.apkPathLocked(); p != "" {
		if st, err := os.Stat(p); err == nil && st.Size() == d.readySize {
			readyUsable = true
		}
	}

	if d.meta != nil {
		out.VersionCode = d.meta.AppVersionCode
		out.VersionName = d.meta.AppVersionName
		out.Tag = d.tag
		out.Notes = d.notes
		out.Size = d.meta.ApkSize
		out.SHA256 = d.meta.ApkSHA256
		if d.meta.HelperVersion != "" {
			out.HelperLatest = d.meta.HelperVersion
		}
		out.ApkReady = readyUsable && d.readyCode == d.meta.AppVersionCode
		out.UpdateAvailable = d.meta.AppVersionCode > curCode
	} else if readyUsable {
		// Never talked to GitHub this run, but a verified APK from an earlier run is on disk.
		out.VersionCode = d.readyCode
		out.VersionName = d.readyName
		out.Tag = d.readyTag
		out.Size = d.readySize
		out.SHA256 = d.readySHA
		out.ApkReady = true
		out.UpdateAvailable = d.readyCode > curCode
	}
	return out
}

func registerDashUpdateRoutes(mux *http.ServeMux, dashToken, dataDir string) {
	registerDashUpdateRoutesWith(mux, dashToken, newDashUpdater(dataDir))
}

func registerDashUpdateRoutesWith(mux *http.ServeMux, dashToken string, d *dashUpdater) {
	mux.HandleFunc("/api/dash/update", dashGuard(dashToken, http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		vc, _ := strconv.ParseInt(q.Get("vc"), 10, 64)
		checkForce := q.Get("check") == "1"
		fetch := q.Get("fetch") == "1"
		d.trigger(checkForce, fetch, vc)
		writeDashJSON(w, http.StatusOK, d.snapshot(vc))
	}))

	mux.HandleFunc("/api/dash/update/apk", dashGuard(dashToken, http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		path := d.apkPathLocked()
		wantSize := d.readySize
		d.mu.Unlock()
		if path == "" {
			writeDashErr(w, http.StatusConflict, "not_ready", "Update APK is not downloaded on the PC yet.")
			return
		}
		f, err := os.Open(path)
		if err != nil {
			writeDashErr(w, http.StatusConflict, "not_ready", "Update APK file is missing on the PC.")
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.Size() != wantSize {
			writeDashErr(w, http.StatusConflict, "not_ready", "Update APK changed on disk.")
			return
		}
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "OmniDash.apk", st.ModTime(), f)
	}))
}

// registerDashHelperUpdateRoute lets the paired phone ask this PC helper to
// update itself now from aRczi137/omnidash (verified by update.go's ECDSA .sig
// check against updatePublicKey before anything is replaced).
func registerDashHelperUpdateRoute(mux *http.ServeMux, dashToken string, u *updater, a *app) {
	mux.HandleFunc("/api/dash/update/helper", dashGuard(dashToken, http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		busy := u.busy
		avail := u.available
		u.mu.Unlock()
		if busy {
			writeDashJSON(w, http.StatusOK, map[string]any{"ok": true, "started": false, "message": "helper update already running"})
			return
		}
		go func() {
			if err := u.check(); err != nil {
				log.Printf("helper self-update check requested by phone failed: %v", err)
				return
			}
			u.install(a)
		}()
		writeDashJSON(w, http.StatusOK, map[string]any{
			"ok": true, "started": true, "available_before_check": avail, "message": "checking signed helper update",
		})
	}))
}
