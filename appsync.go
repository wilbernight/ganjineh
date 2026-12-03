package main

// Office sync folder for the Inspection Assistant («کمک‌یار بازرسی»).
//
// One folder on this server is the single place the app's copies in the office
// get their updates from and share their archive data through:
//
//	<data>/appsync/
//	  access.json                 the app access key, sealed with this server's vault key
//	  updates/manifest.json       newest version: files, sizes, SHA-256 (signed by the developer)
//	  updates/manifest.sig        Ed25519 signature over manifest.json (checked by the app)
//	  updates/packages/<file>     the Mac / Windows packages the manifest lists
//	  archive/staff/<machine>.bin   each machine's staff archive journal (sealed by the app)
//	  archive/history/<machine>.bin each machine's report history (sealed by the app)
//	  machines/<machine>.json     last seen: app version and time (no secrets)
//
// The app talks to /api/appsync/ only, never through the browser login: every
// request carries an HMAC of method, path, machine id, time, a one-time nonce
// and the body's SHA-256, under a key both sides derive from the pairing code
// (LanFileServer.exe -appsync-pair prints it once). The server keeps only that
// auth key (sealed in access.json); the data key, also derived from the code,
// never reaches the server, so archive files here cannot be read on it.
// Each machine may write only its own archive/machines files: one writer per
// file means no two machines ever overwrite each other; the app merges them.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	appsyncPrefix   = "/api/appsync/"
	appsyncSkew     = 5 * time.Minute
	appsyncSmallMax = 64 << 20  // archive journals, manifest
	appsyncPkgMax   = 700 << 20 // one update package
)

var (
	appsyncKey   []byte // nil = not paired yet
	appsyncMu    sync.Mutex
	appsyncSeen  = map[string]time.Time{} // nonces of the last few minutes (replay guard)
	reMachine    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	rePkgName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`)
	reAppID      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{1,39}$`)
	reOwnFile    = regexp.MustCompile(`^(archive/staff|archive/history)/([0-9a-f]{16})\.bin$|^machines/([0-9a-f]{16})\.json$`)
	appsyncDirs  = []string{"updates/packages", "archive/staff", "archive/history", "machines"}
	errNotPaired = errors.New("app sync is not set up on this server (Settings > App sync in the web page, or LanFileServer -appsync-pair)")
)

func appsyncRoot() string { return filepath.Join(dataBase, "appsync") }

// appsyncKeys derives the two keys from a pairing code exactly as the app does
// (bazresi/office_sync.py): auth goes to the server, data stays with the apps.
func appsyncKeys(code []byte) (auth, data []byte) {
	return subKey(code, "bazresi-office-sync/auth/v1"), subKey(code, "bazresi-office-sync/data/v1")
}

func formatPairCode(code []byte) string {
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(code)
	var parts []string
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:min(i+4, len(s))])
	}
	return strings.Join(parts, "-")
}

func appsyncSealKey() []byte { return subKey(encKey, "appsync-access") }

// setupAppsync creates the folder layout and loads (or, with pair, renews) the
// access key. It returns the new pairing code when one was made.
func setupAppsync(pair bool) (string, error) {
	for _, d := range append([]string{"updates"}, appsyncDirs...) {
		if err := os.MkdirAll(filepath.Join(appsyncRoot(), filepath.FromSlash(d)), 0o700); err != nil {
			return "", err
		}
	}
	ap := filepath.Join(appsyncRoot(), "access.json")
	if pair {
		code := randBytes(20)
		auth, _ := appsyncKeys(code)
		js, _ := json.Marshal(map[string]any{"v": 1, "key": base64.StdEncoding.EncodeToString(seal(appsyncSealKey(), auth, []byte("appsync-auth"))),
			"made": time.Now().Unix()})
		tmp := ap + ".tmp"
		if err := os.WriteFile(tmp, js, 0o600); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, ap); err != nil {
			return "", err
		}
		appsyncKey = auth
		return formatPairCode(code), nil
	}
	raw, err := os.ReadFile(ap)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var a struct {
		V   int    `json:"v"`
		Key string `json:"key"`
	}
	if json.Unmarshal(raw, &a) != nil || a.V != 1 {
		return "", errors.New("appsync/access.json is damaged (run -appsync-pair again)")
	}
	ct, err := base64.StdEncoding.DecodeString(a.Key)
	if err != nil {
		return "", errors.New("appsync/access.json is damaged (run -appsync-pair again)")
	}
	k, err := unseal(appsyncSealKey(), ct, []byte("appsync-auth"))
	if err != nil {
		return "", errors.New("appsync/access.json was made with another vault (run -appsync-pair again)")
	}
	appsyncKey = k
	return "", nil
}

// appsyncCanonical is what the app signs: the path from /api/appsync/ on (so a
// base prefix such as /Temporary_Listen_Addresses does not matter).
func appsyncCanonical(method, p, machine, ts, nonce, bodyHash string) []byte {
	return []byte(strings.Join([]string{"bazresi-office-sync/v1", method, p, machine, ts, nonce, bodyHash}, "\n"))
}

func appsyncSig(key []byte, method, p, machine, ts, nonce, bodyHash string) string {
	m := hmac.New(sha256.New, key)
	m.Write(appsyncCanonical(method, p, machine, ts, nonce, bodyHash))
	return hex.EncodeToString(m.Sum(nil))
}

// appsyncAuth checks the request's signature, time and nonce. The body hash is
// the client's claim; for PUT the body is hashed while it is stored and the
// file is kept only when the two agree.
func appsyncAuth(r *http.Request) (machine, bodyHash string, err error) {
	appsyncMu.Lock()
	key := appsyncKey // may be renewed from the web page (handleAppsyncPair)
	appsyncMu.Unlock()
	if key == nil {
		return "", "", errNotPaired
	}
	h := r.Header
	machine, ts, nonce, bodyHash, sig := h.Get("X-Sync-Machine"), h.Get("X-Sync-Time"), h.Get("X-Sync-Nonce"), h.Get("X-Sync-Body"), h.Get("X-Sync-Sig")
	if !reMachine.MatchString(machine) || len(nonce) != 32 || len(bodyHash) != 64 || len(sig) != 64 {
		return "", "", errors.New("bad sync headers")
	}
	t, perr := strconv.ParseInt(ts, 10, 64)
	if perr != nil {
		return "", "", errors.New("bad sync headers")
	}
	now := time.Now()
	if d := now.Sub(time.Unix(t, 0)); d > appsyncSkew || d < -appsyncSkew {
		return "", "", errors.New("clock differs from the server's by more than 5 minutes")
	}
	want := appsyncSig(key, r.Method, r.URL.Path, machine, ts, nonce, bodyHash)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(sig))) {
		return "", "", errors.New("bad signature (pairing code differs?)")
	}
	appsyncMu.Lock()
	defer appsyncMu.Unlock()
	for n, at := range appsyncSeen {
		if now.Sub(at) > 2*appsyncSkew {
			delete(appsyncSeen, n)
		}
	}
	if _, dup := appsyncSeen[nonce]; dup {
		return "", "", errors.New("request replayed")
	}
	appsyncSeen[nonce] = now
	return machine, strings.ToLower(bodyHash), nil
}

// appBase splits an optional "apps/<app>/" prefix off rel: every program of the
// office (کمک‌یار بازرسی, کمک‌یار واحد مالی, ...) keeps its own updates, archive
// and machines under apps/<app>/, all with the one pairing code. A path with no
// prefix is the first program's (the folder's root), as before.
func appBase(rel string) (base, inner string, ok bool) {
	if !strings.HasPrefix(rel, "apps/") {
		return appsyncRoot(), rel, true
	}
	app, inner, found := strings.Cut(strings.TrimPrefix(rel, "apps/"), "/")
	if !found || !reAppID.MatchString(app) {
		return "", "", false
	}
	return filepath.Join(appsyncRoot(), "apps", app), inner, true
}

// appsyncPath maps a relative path to a file on disk, or "" when the path is
// not one the protocol knows (nothing else in the data folder is reachable).
func appsyncPath(rel string) (full string, small bool) {
	base, rel, ok := appBase(rel)
	if !ok {
		return "", false
	}
	switch {
	case rel == "updates/manifest.json" || rel == "updates/manifest.sig":
		return filepath.Join(base, filepath.FromSlash(rel)), true
	case strings.HasPrefix(rel, "updates/packages/") && rePkgName.MatchString(strings.TrimPrefix(rel, "updates/packages/")):
		return filepath.Join(base, "updates", "packages", strings.TrimPrefix(rel, "updates/packages/")), false
	case reOwnFile.MatchString(rel):
		return filepath.Join(base, filepath.FromSlash(rel)), true
	}
	return "", false
}

// ownerOf: the machine allowed to write rel ("" = any paired machine).
func ownerOf(rel string) string {
	_, rel, _ = appBase(rel)
	m := reOwnFile.FindStringSubmatch(rel)
	if m == nil {
		return ""
	}
	if m[2] != "" {
		return m[2]
	}
	return m[3]
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type appsyncEntry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

func handleAppsync(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	blocked, wait := loginBlocked(r)
	mu.Unlock()
	if blocked {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		fail(w, http.StatusTooManyRequests, "too many wrong requests; wait")
		return
	}
	machine, bodyHash, err := appsyncAuth(r)
	if err != nil {
		if errors.Is(err, errNotPaired) {
			fail(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		mu.Lock()
		loginFailed(r)
		mu.Unlock()
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	op, rel, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, appsyncPrefix), "/")
	switch {
	case op == "ping" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{"ok": true, "server": "LanFileServer " + version, "time": time.Now().Unix()})
	case op == "ls" && r.Method == http.MethodGet:
		appsyncList(w, rel)
	case op == "f" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		full, _ := appsyncPath(rel)
		if full == "" {
			fail(w, http.StatusNotFound, "unknown path")
			return
		}
		f, err := os.Open(full)
		if err != nil {
			fail(w, http.StatusNotFound, "not found")
			return
		}
		defer f.Close()
		st, _ := f.Stat()
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", st.ModTime(), f)
	case op == "f" && r.Method == http.MethodPut:
		appsyncPut(w, r, machine, rel, bodyHash)
	default:
		fail(w, http.StatusNotFound, "unknown request")
	}
}

func appsyncList(w http.ResponseWriter, dir string) {
	base, inner, ok := appBase(dir)
	known := false
	for _, d := range appsyncDirs {
		known = known || d == inner
	}
	if !ok || !known {
		fail(w, http.StatusNotFound, "unknown folder")
		return
	}
	des, _ := os.ReadDir(filepath.Join(base, filepath.FromSlash(inner)))
	out := []appsyncEntry{}
	for _, de := range des {
		if de.IsDir() || strings.HasPrefix(de.Name(), ".") || strings.HasSuffix(de.Name(), ".prev") {
			continue
		}
		if full, _ := appsyncPath(dir + "/" + de.Name()); full == "" {
			continue
		}
		st, err := de.Info()
		if err != nil {
			continue
		}
		sum, err := fileSHA(filepath.Join(base, filepath.FromSlash(inner), de.Name()))
		if err != nil {
			continue
		}
		out = append(out, appsyncEntry{de.Name(), st.Size(), st.ModTime().Unix(), sum})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, map[string]any{"files": out})
}

func appsyncPut(w http.ResponseWriter, r *http.Request, machine, rel, bodyHash string) {
	if readOnly {
		fail(w, http.StatusForbidden, "read-only mode")
		return
	}
	full, small := appsyncPath(rel)
	if full == "" {
		fail(w, http.StatusNotFound, "unknown path")
		return
	}
	if own := ownerOf(rel); own != "" && own != machine {
		fail(w, http.StatusForbidden, "a machine may write only its own files")
		return
	}
	if !diskOK() {
		diskFullFail(w)
		return
	}
	limit := int64(appsyncPkgMax)
	if small {
		limit = appsyncSmallMax
	}
	os.MkdirAll(filepath.Dir(full), 0o700) // a program's own folder (apps/<app>/...) on its first upload
	tmp, err := os.CreateTemp(filepath.Dir(full), ".up-*")
	if err != nil {
		fail(w, http.StatusInternalServerError, "cannot write")
		return
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), http.MaxBytesReader(w, r.Body, limit))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		fail(w, http.StatusBadRequest, "upload failed or too large")
		return
	}
	if hex.EncodeToString(h.Sum(nil)) != bodyHash {
		fail(w, http.StatusBadRequest, "body does not match its signed hash")
		return
	}
	if small && exists(full) { // one step back, in case a bad copy is ever written
		os.Remove(full + ".prev")
		os.Link(full, full+".prev")
	}
	if err := os.Rename(tmp.Name(), full); err != nil {
		fail(w, http.StatusInternalServerError, "cannot write")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "size": n, "sha256": bodyHash})
}

// appsyncBanner is the startup line about the sync folder.
func appsyncBanner(code string, err error) {
	fmt.Println(" App sync folder (کمک‌یار بازرسی):", appsyncRoot())
	switch {
	case err != nil:
		fmt.Println("   !!", err)
	case code != "":
		fmt.Println("   >> NEW pairing code (type it once in each app: تنظیمات > همگام‌سازی دفتر):")
		fmt.Println("      " + code)
		fmt.Println("      It is shown only now. Older codes stop working.")
	case appsyncKey == nil:
		fmt.Println("   not paired yet: make a pairing code in the web page (Settings > همگام‌سازی) or run  LanFileServer.exe -appsync-pair")
	default:
		fmt.Println("   paired (to make a new code: -appsync-pair)")
	}
}

// for tests
func newNonce() string { b := make([]byte, 16); rand.Read(b); return hex.EncodeToString(b) }

// checkVaultPassword reports whether pw is the startup password (it must open
// this server's vault.json and give the same keys the server is running with).
func checkVaultPassword(pw string) bool {
	raw, err := os.ReadFile(filepath.Join(dataBase, "vault.json"))
	if err != nil || pw == "" {
		return false
	}
	var v vaultFile
	if json.Unmarshal(raw, &v) != nil || v.V != 1 {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(v.Salt)
	sealed, err2 := base64.StdEncoding.DecodeString(v.Key)
	if err1 != nil || err2 != nil {
		return false
	}
	mk, err := unseal(passKey(pw, &v, salt), sealed, []byte("master"))
	return err == nil && hmac.Equal(subKey(mk, "content"), encKey)
}

// handleAppsyncPair is the browser way to do -appsync-pair (admins only).
// GET: is the folder paired and since when. POST {"password"}: after the
// startup password is checked, makes a new pairing code and returns it once
// (older codes stop working at once).
func handleAppsyncPair(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r) {
		fail(w, http.StatusForbidden, "admin only")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		var a struct {
			Made int64 `json:"made"`
		}
		if raw, err := os.ReadFile(filepath.Join(appsyncRoot(), "access.json")); err == nil {
			json.Unmarshal(raw, &a)
		}
		appsyncMu.Lock()
		paired := appsyncKey != nil
		appsyncMu.Unlock()
		writeJSON(w, map[string]any{"paired": paired, "made": a.Made, "folder": appsyncRoot()})
	case http.MethodPost:
		mu.Lock()
		blocked, wait := loginBlocked(r)
		mu.Unlock()
		if blocked {
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			fail(w, http.StatusTooManyRequests, fmt.Sprintf("locked:%d", wait))
			return
		}
		var q struct {
			Password string `json:"password"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&q)
		if !checkVaultPassword(q.Password) {
			mu.Lock()
			loginFailed(r)
			mu.Unlock()
			fail(w, http.StatusForbidden, "wrong password")
			return
		}
		if readOnly {
			fail(w, http.StatusForbidden, "read-only mode")
			return
		}
		appsyncMu.Lock()
		code, err := setupAppsync(true)
		appsyncMu.Unlock()
		if err != nil {
			fail(w, http.StatusInternalServerError, "cannot write: "+err.Error())
			return
		}
		log.Printf("app sync: new pairing code made from the web by %s (older codes stop working)", clientIP(r))
		writeJSON(w, map[string]any{"ok": true, "code": code, "made": time.Now().Unix()})
	default:
		fail(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// appsyncEdition is one program's published version and the machines seen for it.
type appsyncEdition struct {
	Folder    string           `json:"folder"` // "" = the first program (کمک‌یار بازرسی, folder root); else apps/<id>
	Version   string           `json:"version"`
	Published string           `json:"published"`
	Notes     string           `json:"notes"`
	Packages  []map[string]any `json:"packages"`
	Machines  []map[string]any `json:"machines"`
}

// readManifest fills the version fields of ed from base/updates/manifest.json.
func readManifest(base string, ed *appsyncEdition) {
	raw, err := os.ReadFile(filepath.Join(base, "updates", "manifest.json"))
	if err != nil {
		return
	}
	var m struct {
		Version   string           `json:"version"`
		Published string           `json:"published"`
		Notes     string           `json:"notes"`
		Packages  []map[string]any `json:"packages"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	ed.Version, ed.Published, ed.Notes = m.Version, m.Published, m.Notes
	for _, p := range m.Packages { // keep only the harmless, display fields
		ed.Packages = append(ed.Packages, map[string]any{"platform": p["platform"], "file": p["file"], "size": p["size"]})
	}
}

// readMachines lists base/machines/*.json (name, version, platform, last seen),
// flagging any machine whose version is not the published one.
func readMachines(base, latest string, ed *appsyncEdition) {
	des, _ := os.ReadDir(filepath.Join(base, "machines"))
	for _, de := range des {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") || strings.HasSuffix(de.Name(), ".prev") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(base, "machines", de.Name()))
		if err != nil {
			continue
		}
		var mi struct {
			Label    string `json:"label"`
			Version  string `json:"version"`
			Platform string `json:"platform"`
			Time     int64  `json:"time"`
		}
		if json.Unmarshal(raw, &mi) != nil {
			continue
		}
		ed.Machines = append(ed.Machines, map[string]any{
			"label": mi.Label, "version": mi.Version, "platform": mi.Platform, "time": mi.Time,
			"behind": latest != "" && mi.Version != "" && mi.Version != latest})
	}
	sort.Slice(ed.Machines, func(i, j int) bool {
		return fmt.Sprint(ed.Machines[i]["label"]) < fmt.Sprint(ed.Machines[j]["label"])
	})
}

// handleAppsyncStatus (admins only, GET) is what the Sync tab shows under the
// pairing code: the version offered for update and the machines that have
// synced, per program, so the office can see who is still on an old version.
func handleAppsyncStatus(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r) {
		fail(w, http.StatusForbidden, "admin only")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	appsyncMu.Lock()
	paired := appsyncKey != nil
	appsyncMu.Unlock()

	bases := []struct{ folder, dir string }{{"", appsyncRoot()}}
	if apps, err := os.ReadDir(filepath.Join(appsyncRoot(), "apps")); err == nil {
		for _, a := range apps {
			if a.IsDir() && reAppID.MatchString(a.Name()) {
				bases = append(bases, struct{ folder, dir string }{a.Name(), filepath.Join(appsyncRoot(), "apps", a.Name())})
			}
		}
	}
	editions := []appsyncEdition{}
	for _, b := range bases {
		ed := appsyncEdition{Folder: b.folder, Packages: []map[string]any{}, Machines: []map[string]any{}}
		readManifest(b.dir, &ed)
		readMachines(b.dir, ed.Version, &ed)
		if ed.Version == "" && len(ed.Machines) == 0 { // an empty apps/<x> folder: skip it
			continue
		}
		editions = append(editions, ed)
	}
	writeJSON(w, map[string]any{"paired": paired, "editions": editions})
}
