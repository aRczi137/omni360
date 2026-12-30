package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Installed games on the console. Primary source: Omni360's own Library.cache
// (/Game/Library.cache over FTP, format from LibraryCache.cpp "OLC2"), which
// carries exact display names, Title IDs, package paths and embedded thumbnails.
// Fallback when the cache isn't on disk: walking Content\<0000000000000000> and
// Games folders over FTP.

const libraryCacheMagic uint32 = 0x4F4C4332

type dashGame struct {
	Idx         int    `json:"idx"`
	TitleID     string `json:"tid"`
	Name        string `json:"name"`
	ContentType string `json:"ctype"`
	Path        string `json:"path"` // FTP folder containing the game / package
	Folder      bool   `json:"folder"`
	Size        int64  `json:"size,omitempty"`
	HasIcon     bool   `json:"has_icon"`
}

type libGameRaw struct {
	titleID     uint32
	contentType uint32
	folder      bool
	name        string
	pkgPath     string
	titleThumb  []byte
	contThumb   []byte
}

type byteCursor struct {
	b []byte
	i int
}

func (c *byteCursor) take(n int) ([]byte, error) {
	if n < 0 || c.i < 0 || n > len(c.b)-c.i {
		return nil, errors.New("truncated library cache")
	}
	s := c.b[c.i : c.i+n]
	c.i += n
	return s, nil
}

func (c *byteCursor) u32() (uint32, error) {
	b, err := c.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (c *byteCursor) u8() (byte, error) {
	b, err := c.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (c *byteCursor) str(maxLen uint32) (string, error) {
	n, err := c.u32()
	if err != nil || n > maxLen {
		return "", errors.New("bad string length")
	}
	b, err := c.take(int(n))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (c *byteCursor) blob(maxLen uint32) ([]byte, error) {
	n, err := c.u32()
	if err != nil || n > maxLen {
		return nil, errors.New("bad blob length")
	}
	return c.take(int(n))
}

func parseLibraryCacheRaw(data []byte) ([]libGameRaw, error) {
	c := &byteCursor{b: data}
	magic, err := c.u32()
	if err != nil || magic != libraryCacheMagic {
		return nil, errors.New("not an OLC2 library cache")
	}
	if _, err = c.str(2048); err != nil { // folders string
		return nil, err
	}
	folderCount, err := c.u32()
	if err != nil || folderCount > 128 {
		return nil, errors.New("bad folderCount")
	}
	if _, err = c.take(int(folderCount) * 4); err != nil {
		return nil, err
	}
	count, err := c.u32()
	if err != nil || count > 20000 {
		return nil, errors.New("bad game count")
	}
	out := make([]libGameRaw, 0, count)
	for i := uint32(0); i < count; i++ {
		var g libGameRaw
		if g.titleID, err = c.u32(); err != nil {
			return nil, err
		}
		if g.contentType, err = c.u32(); err != nil {
			return nil, err
		}
		flags, err := c.u8()
		if err != nil {
			return nil, err
		}
		g.folder = flags&1 != 0
		if g.name, err = c.str(1024); err != nil {
			return nil, err
		}
		if g.pkgPath, err = c.str(2048); err != nil {
			return nil, err
		}
		if g.titleThumb, err = c.blob(64 * 1024); err != nil {
			return nil, err
		}
		if g.contThumb, err = c.blob(64 * 1024); err != nil {
			return nil, err
		}
		if _, err = c.u32(); err != nil { // mediaId
			return nil, err
		}
		if _, err = c.u8(); err != nil { // discNumber
			return nil, err
		}
		if _, err = c.u8(); err != nil { // discCount
			return nil, err
		}
		other, err := c.u32()
		if err != nil || other > 64 {
			return nil, errors.New("bad otherDiscCount")
		}
		for d := uint32(0); d < other; d++ {
			if _, err = c.u8(); err != nil { // number
				return nil, err
			}
			if _, err = c.u8(); err != nil { // folder flags
				return nil, err
			}
			if _, err = c.u32(); err != nil { // mediaId
				return nil, err
			}
			if _, err = c.str(2048); err != nil {
				return nil, err
			}
		}
		out = append(out, g)
	}
	return out, nil
}

// consolePathToFTP turns "Hdd1:\Games\Halo 3" into "/Hdd1/Games/Halo 3".
func consolePathToFTP(p string) string {
	p = strings.TrimSpace(p)
	idx := strings.IndexByte(p, ':')
	if idx <= 0 {
		return cleanFTPJoinBest(p)
	}
	drive := strings.ToLower(p[:idx])
	canon := map[string]string{
		"hdd1": "Hdd1", "hddx": "HddX", "usb0": "Usb0", "usb1": "Usb1",
		"usb2": "Usb2", "game": "Game", "dvd": "Dvd",
	}
	dn, ok := canon[drive]
	if !ok {
		dn = strings.ToUpper(p[:1]) + drive[1:]
	}
	rest := strings.TrimLeft(p[idx+1:], "\\/")
	rest = strings.ReplaceAll(rest, "\\", "/")
	if rest == "" {
		return "/" + dn
	}
	return cleanFTPJoinBest("/" + dn + "/" + rest)
}

func cleanFTPJoinBest(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

func ftpParent(p string) string {
	p = cleanFTPJoinBest(p)
	i := strings.LastIndexByte(p, '/')
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func baseNameOf(p string) string {
	p = strings.TrimRight(strings.ReplaceAll(p, "\\", "/"), "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

type gameWithIcon struct {
	g   dashGame
	ico []byte
}

type dashGamesStore struct {
	mu        sync.Mutex
	games     []dashGame
	icons     map[int][]byte
	source    string
	fetchedAt time.Time
}

func newDashGamesStore() *dashGamesStore {
	return &dashGamesStore{icons: make(map[int][]byte)}
}

func contentTypeIsGame(hexType string) bool {
	switch strings.ToUpper(hexType) {
	case "00001000", "00004000", "00005000", "00007000", "00080000", "000A0000", "000D0000", "000E0000":
		return true
	}
	return false
}

func decodeThumbRGBA(b []byte, w, h int) []byte {
	if len(b) == 0 {
		return nil
	}
	img, _, err := image.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return rgbaFromImage(img, w, h)
}

func gameIconFromRaw(r libGameRaw) []byte {
	tb := r.titleThumb
	if len(tb) == 0 {
		tb = r.contThumb
	}
	if len(tb) == 0 {
		return nil
	}
	img, _, err := image.Decode(bytes.NewReader(tb))
	if err != nil {
		return nil
	}
	return rgbaFromImage(squareCropCenter(img), 128, 128)
}

func (s *dashGamesStore) get(fb *ftpBridge, force bool) ([]dashGame, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force && s.games != nil && time.Since(s.fetchedAt) < 20*time.Second {
		return s.games, s.source, nil
	}

	f, err := fb.connect()
	if err != nil {
		return nil, "", err
	}
	defer f.close()

	// Primary: Omni360's own library cache, one small file read.
	pairs := s.readCache(f)
	source := "library"
	if pairs == nil {
		source = "ftp-scan"
		pairs = s.scanOverFTP(f)
	}

	games := make([]dashGame, len(pairs))
	icons := make(map[int][]byte, len(pairs))
	for i, p := range pairs {
		games[i] = p.g
		games[i].Idx = i
		if len(p.ico) == 128*128*4 {
			icons[i] = p.ico
			games[i].HasIcon = true
		}
	}
	s.games = games
	s.icons = icons
	s.source = source
	s.fetchedAt = time.Now()
	return games, source, nil
}

func (s *dashGamesStore) readCache(f *ftpClient) []gameWithIcon {
	data, err := f.download("/Game/Library.cache", 64<<20)
	if err != nil {
		return nil
	}
	raw, err := parseLibraryCacheRaw(data)
	if err != nil {
		return nil
	}
	out := make([]gameWithIcon, 0, len(raw))
	for _, r := range raw {
		ftpPath := consolePathToFTP(r.pkgPath)
		openDir := ftpPath
		if !r.folder && strings.Contains(baseNameOf(ftpPath), ".") {
			openDir = ftpParent(ftpPath)
		}
		name := strings.TrimSpace(r.name)
		if name == "" {
			name = baseNameOf(ftpPath)
		}
		out = append(out, gameWithIcon{
			g: dashGame{
				TitleID:     hex8(r.titleID),
				Name:        name,
				ContentType: hex8(r.contentType),
				Path:        openDir,
				Folder:      r.folder,
			},
			ico: gameIconFromRaw(r),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].g.Name), strings.ToLower(out[j].g.Name)
		if li == lj {
			return out[i].g.Name < out[j].g.Name
		}
		return li < lj
	})
	return out
}

func isHexN(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *dashGamesStore) scanOverFTP(f *ftpClient) []gameWithIcon {
	seen := map[string]bool{}
	out := []gameWithIcon{}
	deadline := time.Now().Add(30 * time.Second)

	add := func(g dashGame) {
		key := strings.ToLower(g.Path) + "|" + g.TitleID
		if seen[key] || len(out) >= 4000 {
			return
		}
		seen[key] = true
		out = append(out, gameWithIcon{g: g})
	}

	drives := []string{"Hdd1", "Usb0", "Usb1", "Usb2", "HddX"}
	for _, d := range drives {
		if time.Now().After(deadline) {
			break
		}
		contentRoot := "/" + d + "/Content/0000000000000000"
		titles, err := f.list(contentRoot)
		if err == nil {
			steps := 0
			for _, t := range titles {
				if time.Now().After(deadline) || steps >= 60 {
					break
				}
				if !t.Dir || !isHexN(t.Name, 8) {
					continue
				}
				types, lerr := f.list(t.Path)
				if lerr != nil {
					continue
				}
				for _, ct := range types {
					steps++
					if steps > 60 || time.Now().After(deadline) {
						break
					}
					if !ct.Dir || !contentTypeIsGame(ct.Name) {
						continue
					}
					files, ferr := f.list(ct.Path)
					if ferr != nil {
						continue
					}
					var best *ftpEntry
					for i := range files {
						if files[i].Dir {
							continue
						}
						if best == nil || files[i].Size > best.Size {
							best = &files[i]
						}
					}
					if best == nil {
						continue
					}
					name := best.Name
					if dot := strings.LastIndexByte(name, '.'); dot > 0 {
						name = name[:dot]
					}
					if isHexN(name, 32) || isHexN(name, 16) {
						name = "Title " + strings.ToUpper(t.Name)
					}
					tid, _ := strconv.ParseUint(t.Name, 16, 32)
					add(dashGame{
						TitleID:     hex8(uint32(tid)),
						Name:        name,
						ContentType: strings.ToUpper(ct.Name),
						Path:        ct.Path,
						Folder:      false,
						Size:        best.Size,
					})
				}
			}
		}

		// Extracted folder games: <drive>:\Games\<Game>\default.xex.
		gamesRoot := "/" + d + "/Games"
		gdirs, err := f.list(gamesRoot)
		if err != nil {
			continue
		}
		checked := 0
		for _, gd := range gdirs {
			if !gd.Dir || checked >= 50 || time.Now().After(deadline) {
				continue
			}
			checked++
			children, cerr := f.list(gd.Path)
			if cerr != nil {
				continue
			}
			hasExe := false
			for _, ch := range children {
				if ch.Dir {
					continue
				}
				low := strings.ToLower(ch.Name)
				if strings.HasSuffix(low, ".xex") || strings.HasSuffix(low, ".xbe") {
					hasExe = true
					break
				}
			}
			if hasExe {
				gtid := ""
				if isHexN(gd.Name, 8) {
					v, _ := strconv.ParseUint(gd.Name, 16, 32)
					gtid = hex8(uint32(v))
				}
				add(dashGame{
					TitleID: gtid,
					Name:    gd.Name,
					Path:    gd.Path,
					Folder:  true,
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].g.Name), strings.ToLower(out[j].g.Name)
		if li == lj {
			return out[i].g.Name < out[j].g.Name
		}
		return li < lj
	})
	return out
}

func registerDashGames(mux *http.ServeMux, dashToken string, fb *ftpBridge, gs *dashGamesStore) {
	mux.HandleFunc("/api/dash/games", dashGuard(dashToken, http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		force := r.URL.Query().Get("refresh") == "1"
		games, source, err := gs.get(fb, force)
		if err != nil {
			writeFTPErr(w, err)
			return
		}
		writeDashJSON(w, http.StatusOK, map[string]any{"ok": true, "source": source, "games": games})
	}))

	mux.HandleFunc("/api/dash/game_icon", dashGuard(dashToken, http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		idx, err := strconv.Atoi(r.URL.Query().Get("idx"))
		if err != nil || idx < 0 {
			writeDashErr(w, http.StatusBadRequest, "bad_idx", "bad idx")
			return
		}
		gs.mu.Lock()
		rgba := gs.icons[idx]
		gs.mu.Unlock()
		if len(rgba) != 128*128*4 {
			if tid := r.URL.Query().Get("tid"); tid != "" {
				if fbRgba := fetchGameFallbackIcon(tid); fbRgba != nil {
					rgba = fbRgba
					gs.mu.Lock()
					gs.icons[idx] = rgba
					gs.mu.Unlock()
				}
			}
		}
		if len(rgba) != 128*128*4 {
			writeDashErr(w, http.StatusNotFound, "no_icon", "no icon")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(rgba)))
		w.Header().Set("X-Img-W", "128")
		w.Header().Set("X-Img-H", "128")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rgba)
	}))
}

// fallbackGameIcon can be used by clients to request an icon by Title ID when
// the game came from the FTP scan without embedded thumbnails.
func fetchGameFallbackIcon(tid string) []byte {
	if len(tid) != 8 {
		return nil
	}
	v, err := strconv.ParseUint(tid, 16, 32)
	if err != nil || v == 0 || (uint32(v)&0xFF000000) == 0xEC000000 {
		return nil
	}
	u := "http://download.xbox.com/content/images/66acd000-77fe-1000-9115-d802" + strings.ToLower(tid) + "/1033/background.jpg"
	img, err := fetchImage(dashCoverHTTP, u, nil)
	if err != nil {
		return nil
	}
	return rgbaFromImage(squareCropCenter(img), 128, 128)
}
