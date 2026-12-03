package main

// Per-computer names and private folders.
//   - The admin (someone on the server PC itself) gives a computer's IP a
//     name; that computer then gets its own private folder.
//   - Only computers with that IP (and the admin) can open the folder.
//     Everyone else may only send files/folders into it, without seeing it.
//   - Private folders live in <data>/private/<id>, encrypted like the rest.
//     In the API they are the path "/:<id>/..." (":" cannot be in a name).
//   - users.json is sealed with the master key (names and IPs not readable).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	dataBase string
	usersKey []byte

	usersMu sync.Mutex
	users   []user
	recent  = map[string]time.Time{} // ip -> last request (this run only)
)

type user struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	IPs  []string `json:"ips"`
	Kind string   `json:"kind,omitempty"` // "" = one computer, "unit" = a department's shared folder
	Send string   `json:"send,omitempty"` // unit only: code of its own send page /s/<code> ("" = none)
	// building floor, e.g. "طبقه ۳" or "همکف" (groups people in "send to")
	Floor string `json:"floor,omitempty"`
	// confidentiality of the private folder (see secret.go):
	// lvlNormal, lvlConfidential (no admin except the server PC), lvlSecret (owner + PIN only)
	Level int    `json:"level,omitempty"`
	Pin   string `json:"pin,omitempty"` // lvlSecret: scrypt hash of the owner's PIN (never sent to browsers)
	// forgotten PIN: an admin allows a reset that only the owner's own computer can use (see pinreset in secret.go)
	ResetUntil int64    `json:"resetUntil,omitempty"` // unix time the permission ends
	ResetIPs   []string `json:"resetIps,omitempty"`   // the folder's IPs when it was allowed (any change cancels it)
	IPAt       int64    `json:"ipAt,omitempty"`       // when the IPs of this secret folder last changed
}

// cleanFloor normalizes a floor name: single spaces, at most 30 letters.
func cleanFloor(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), " ")
	return s, len([]rune(s)) <= 30
}

func (u *user) has(ip string) bool {
	ip = normIP(ip)
	for _, x := range u.IPs {
		if x == ip {
			return true
		}
	}
	return false
}

type usersFile struct {
	V    int    `json:"v"`
	Data string `json:"data"`
}

var (
	errForbidden = errors.New("private folder")
	errNoUser    = errors.New("folder not found")
)

func usersPath() string { return filepath.Join(dataBase, "users.json") }

func loadUsers() error {
	b, err := os.ReadFile(usersPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var f usersFile
	if json.Unmarshal(b, &f) != nil {
		return errors.New("users.json is damaged")
	}
	ct, _ := base64.StdEncoding.DecodeString(f.Data)
	pt, err := unseal(usersKey, ct, []byte("users"))
	if err != nil {
		return errors.New("users.json is damaged or from another vault")
	}
	usersMu.Lock()
	defer usersMu.Unlock()
	return json.Unmarshal(pt, &users)
}

func loadAll() error {
	loadSettings()
	return loadUsers()
}

// saveUsers is called with usersMu held.
func saveUsers() error {
	pt, _ := json.Marshal(users)
	b, _ := json.Marshal(usersFile{V: 1, Data: base64.StdEncoding.EncodeToString(seal(usersKey, pt, []byte("users")))})
	tmp := usersPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, usersPath())
}

// Login page heading: "ارسال فایل برای واحد <unitTitle>" (set by the admin).
var (
	ipNames   = map[string]string{} // ip -> full name the person typed at login
	unitTitle string
	netPrefix string // admin-set IP range for quick entry, e.g. "192.168.77."
)

func settingsPath() string { return filepath.Join(dataBase, "settings.json") }

func loadSettings() {
	b, err := os.ReadFile(settingsPath())
	if err != nil {
		return
	}
	var f usersFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	ct, _ := base64.StdEncoding.DecodeString(f.Data)
	pt, err := unseal(usersKey, ct, []byte("settings"))
	if err != nil {
		return
	}
	var st struct {
		Unit   string            `json:"unit"`
		Inbox  string            `json:"inbox"`
		Prefix string            `json:"prefix"`
		Names  map[string]string `json:"names"`
		Days   *int              `json:"trashDays"`
		Admins []string          `json:"admins"`
		Allow  []string          `json:"allow"`
		SLim   bool              `json:"sharedLimited"`
		SUnits []string          `json:"sharedUnits"`
	}
	if json.Unmarshal(pt, &st) == nil {
		unitTitle, inboxUnit, netPrefix = st.Unit, st.Inbox, st.Prefix
		sharedLimited, sharedUnits = st.SLim, st.SUnits
		if rs, txt, err := parseRanges(st.Allow); err == nil {
			setAllowed(rs, txt)
		} else {
			log.Printf("!! settings: allowed IP ranges ignored: %v", err)
		}
		if st.Days != nil {
			trashDays = *st.Days
		}
		adminMu.Lock()
		adminIPs = st.Admins
		adminMu.Unlock()
		if st.Names != nil {
			ipNames = st.Names
		}
	}
}

func saveSettings() error {
	adminMu.RLock()
	ad := append([]string{}, adminIPs...)
	adminMu.RUnlock()
	pt, _ := json.Marshal(map[string]any{"unit": unitTitle, "inbox": inboxUnit, "prefix": netPrefix, "names": ipNames, "trashDays": trashDays, "admins": ad, "allow": allowedList(),
		"sharedLimited": sharedLimited, "sharedUnits": sharedUnits})
	b, _ := json.Marshal(usersFile{V: 1, Data: base64.StdEncoding.EncodeToString(seal(usersKey, pt, []byte("settings")))})
	tmp := settingsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, settingsPath())
}

// handleBrand (no login needed): what the login page shows.
func handleBrand(w http.ResponseWriter, r *http.Request) {
	usersMu.Lock()
	defer usersMu.Unlock()
	if c := r.URL.Query().Get("u"); c != "" { // a unit's own send page
		t := ""
		if u := unitBySend(c); u != nil {
			t = u.Name
		}
		writeJSON(w, map[string]string{"unit": t, "own": "1"})
		return
	}
	writeJSON(w, map[string]string{"unit": unitTitle})
}

var reSendCode = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

// codes that are already addresses of the program
var reservedCodes = map[string]bool{"s": true, "login": true, "logout": true, "setup": true, "api": true, "assets": true, "dl": true, "favicon": true}

// isSendCodePath: p is "/<code>" (or "/<code>/") of a unit's send page.
func isSendCodePath(p string) bool {
	c := strings.Trim(p, "/")
	if c == "" || strings.Contains(c, "/") {
		return false
	}
	usersMu.Lock()
	defer usersMu.Unlock()
	return unitBySend(c) != nil
}

// unitBySend finds the unit whose send page code is c (usersMu held).
func unitBySend(c string) *user {
	c = strings.ToLower(strings.TrimSpace(c))
	if c == "" {
		return nil
	}
	for i := range users {
		if users[i].Kind == "unit" && users[i].Send == c {
			return &users[i]
		}
	}
	return nil
}

// ipPrefix: the first three parts of this server's LAN address ("10.6.0.").
func ipPrefix() string {
	if netPrefix != "" {
		return netPrefix
	}
	for _, ip := range lanIPs() {
		if i := strings.LastIndex(ip, "."); i > 0 && strings.Count(ip, ".") == 3 {
			return ip[:i+1]
		}
	}
	return ""
}

var (
	adminMu  sync.RWMutex
	adminIPs []string // computers with admin rights besides the server itself
)

func privRoot(id string) string { return filepath.Join(dataBase, "private", id) }

var localIPs = func() map[string]bool {
	m := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			m[ipn.IP.String()] = true
		}
	}
	return m
}()

// isAdmin: requests from the server PC itself (localhost or its own LAN IP).
// isServer: the request comes from the server computer itself.
func isServer(r *http.Request) bool {
	ip := net.ParseIP(clientIP(r))
	return ip != nil && (ip.IsLoopback() || localIPs[ip.String()])
}

// isAdmin: the server itself, or a computer the admin gave admin rights to.
func isAdmin(r *http.Request) bool {
	if isServer(r) {
		return true
	}
	adminMu.RLock()
	defer adminMu.RUnlock()
	return slices.Contains(adminIPs, normIP(clientIP(r)))
}

func normIP(s string) string {
	if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	return ""
}

func userByID(id string) *user {
	for i := range users {
		if users[i].ID == id {
			return &users[i]
		}
	}
	return nil
}

// userByIP: the computer (not unit) with this IP.
func userByIP(ip string) *user {
	for i := range users {
		if users[i].Kind == "" && users[i].has(ip) {
			return &users[i]
		}
	}
	return nil
}

// isOwner: the computer itself, or a member of the unit (never "because admin").
func isOwner(r *http.Request, u *user) bool {
	if u.Kind == "unit" {
		return u.has(clientIP(r))
	}
	return userByIP(clientIP(r)) == u
}

// canOpenSpace decides who may look inside a private folder, by its level:
//   - normal:       the owner and every admin
//   - confidential: the owner and the server computer only (not admin IPs)
//   - secret:       the owner only, after entering the folder PIN in this
//     login (nobody else, not even the server computer)
func canOpenSpace(r *http.Request, u *user) bool {
	switch u.Level {
	case lvlSecret:
		return isOwner(r, u) && pinUnlocked(r, u.ID)
	case lvlConfidential:
		return isServer(r) || isOwner(r, u)
	}
	return isAdmin(r) || isOwner(r, u)
}

func noteClient(r *http.Request) {
	usersMu.Lock()
	recent[normIP(clientIP(r))] = time.Now()
	usersMu.Unlock()
}

const (
	accRead   = iota // list, download
	accWrite         // upload, new folder (allowed into anyone's private folder)
	accModify        // delete, rename
)

// resolve maps an API path to the folder/file on disk and checks access,
// including passwords on single items (see locks.go).
// spaceRoot is the root of the shared or private space the path is in.
func resolve(r *http.Request, p string, mode int) (full, spaceRoot string, err error) {
	full, spaceRoot, err = resolveRaw(r, p, mode)
	if err == nil && spaceRoot != root && spaceRoot != inboxRoot() {
		if e := checkItemLocks(r, full, spaceRoot); e != nil {
			return "", "", e
		}
	}
	return full, spaceRoot, err
}

// resolveRaw is resolve without the item-password check.
func resolveRaw(r *http.Request, p string, mode int) (full, spaceRoot string, err error) {
	clean := path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	if !strings.HasPrefix(clean, "/:") {
		usersMu.Lock()
		ok := canOpenShared(r)
		usersMu.Unlock()
		if !ok { // the all-units shared space has its own access list
			return "", "", errForbidden
		}
		full, err = mapPath(root, clean)
		return full, root, err
	}
	id, rest, _ := strings.Cut(clean[2:], "/")
	if id == inboxID { // files sent to our unit: members only, no sending in through here
		usersMu.Lock()
		ok := canOpenInbox(r)
		usersMu.Unlock()
		if !ok {
			return "", "", errForbidden
		}
		sr := inboxRoot()
		if err := os.MkdirAll(sr, 0o700); err != nil {
			return "", "", err
		}
		full, err = mapPath(sr, "/"+rest)
		return full, sr, err
	}
	usersMu.Lock()
	u := userByID(id)
	mine := u != nil && canOpenSpace(r, u)
	locked := u != nil && !mine && u.Level == lvlSecret && isOwner(r, u)
	usersMu.Unlock()
	if u == nil {
		return "", "", errNoUser
	}
	if !mine && mode != accWrite {
		if locked {
			return "", "", errLocked // the owner must enter the folder PIN first
		}
		return "", "", errForbidden
	}
	sr := privRoot(id)
	if err := os.MkdirAll(sr, 0o700); err != nil {
		return "", "", err
	}
	full, err = mapPath(sr, "/"+rest)
	return full, sr, err
}

func resolveFail(w http.ResponseWriter, err error) {
	if errors.Is(err, errItemLocked) {
		fail(w, http.StatusForbidden, "item locked")
		return
	}
	if errors.Is(err, errLocked) {
		fail(w, http.StatusForbidden, "folder locked")
		return
	}
	if errors.Is(err, errForbidden) {
		fail(w, http.StatusForbidden, "private folder")
		return
	}
	fail(w, 400, err.Error())
}

type person struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind,omitempty"`
	Member bool   `json:"member,omitempty"` // this client may open it
	Send   string `json:"send,omitempty"`   // unit's own send page code (members and admins only)
	Floor  string `json:"floor,omitempty"`  // building floor (for "send to": floors, then people)
	Level  int    `json:"level,omitempty"`  // confidentiality level of the folder
	Owner  bool   `json:"owner,omitempty"`  // this client owns it (may change its level)
	Locked bool   `json:"locked,omitempty"` // secret folder of this client, PIN not entered yet
	Reset  bool   `json:"reset,omitempty"`  // owner only: an admin allowed setting a new PIN (forgotten PIN)
}

// infoUsers adds the user part of /api/info.
func infoUsers(r *http.Request, m map[string]any) {
	usersMu.Lock()
	defer usersMu.Unlock()
	admin := isAdmin(r)
	m["admin"] = admin
	m["ip"] = normIP(clientIP(r))
	m["myName"] = ipNames[normIP(clientIP(r))]
	if u := userByIP(clientIP(r)); u != nil {
		m["me"] = person{ID: u.ID, Name: u.Name}
	}
	ps := []person{}
	for i := range users {
		u := &users[i]
		p := person{ID: u.ID, Name: u.Name, Kind: u.Kind, Member: canOpenSpace(r, u), Floor: u.Floor, Level: u.Level, Owner: isOwner(r, u)}
		p.Locked = p.Owner && !p.Member && u.Level == lvlSecret
		p.Reset = p.Owner && pinResetOpen(u)
		if p.Member {
			p.Send = u.Send
		}
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	m["people"] = ps
	m["shared"] = canOpenShared(r)
	if unitTitle != "" && canOpenInbox(r) {
		m["inbox"] = map[string]string{"unit": unitTitle}
	}
}

// handleUsers: admin only. GET lists users and recently seen IPs;
// POST {op:"save"|"del", id, name, ips} changes them.
func handleUsers(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r) {
		fail(w, http.StatusForbidden, "admin only")
		return
	}
	usersMu.Lock()
	defer usersMu.Unlock()
	if r.Method == http.MethodGet {
		type seen struct {
			IP      string `json:"ip"`
			Ago     int64  `json:"ago"`
			Name    string `json:"name"`
			Claimed string `json:"claimed"` // name typed at login
		}
		rs := []seen{}
		for ip, t := range recent {
			if ip == "" || localIPs[ip] || net.ParseIP(ip).IsLoopback() {
				continue
			}
			n := ""
			if u := userByIP(ip); u != nil {
				n = u.Name
			}
			rs = append(rs, seen{ip, int64(time.Since(t).Seconds()), n, ipNames[ip]})
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].Ago < rs[j].Ago })
		us := make([]user, len(users))
		copy(us, users)
		for i := range us {
			us[i].Pin = "" // the PIN hash never leaves the server
		}
		adminMu.RLock()
		ad := append([]string{}, adminIPs...)
		adminMu.RUnlock()
		writeJSON(w, map[string]any{"users": us, "recent": rs, "unit": unitTitle, "inbox": inboxUnit, "prefix": ipPrefix(), "names": ipNames,
			"admins": ad, "server": isServer(r), "trashDays": trashDays, "allow": allowedList(), "myIP": normIP(clientIP(r)),
			"sharedLimited": sharedLimited, "sharedUnits": append([]string{}, sharedUnits...)})
		return
	}
	var q struct {
		Op    string   `json:"op"`
		Kind  string   `json:"kind"`
		ID    string   `json:"id"`
		Name  string   `json:"name"`
		IPs   []string `json:"ips"`
		Floor string   `json:"floor"`
		Level *int     `json:"level"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q) != nil {
		fail(w, 400, "bad request")
		return
	}
	switch q.Op {
	case "admins": // only the server computer itself may change who is admin
		if !isServer(r) {
			fail(w, http.StatusForbidden, "server only")
			return
		}
		ips := []string{}
		for _, x := range q.IPs {
			ip := normIP(x)
			if ip == "" {
				fail(w, 400, "invalid ip: "+x)
				return
			}
			if !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
		adminMu.Lock()
		adminIPs = ips
		adminMu.Unlock()
		if err := saveSettings(); err != nil {
			fail(w, 500, "cannot save")
			return
		}
		log.Printf("admin rights now: server + %v", ips)
		writeJSON(w, map[string]any{"ok": true, "admins": ips})
		return
	case "sendpage": // a unit's own send page: /s/<code>
		u := userByID(q.ID)
		if u == nil || u.Kind != "unit" {
			fail(w, 404, "not found")
			return
		}
		code := strings.ToLower(strings.TrimSpace(q.Name))
		if code != "" && (!reSendCode.MatchString(code) || reservedCodes[code]) {
			fail(w, 400, "invalid code")
			return
		}
		for i := range users {
			if code != "" && users[i].Send == code && users[i].ID != u.ID {
				fail(w, 400, "code already used by "+users[i].Name)
				return
			}
		}
		u.Send = code
	case "allow": // allowed IP ranges; outside them nobody can connect (the server itself always can)
		rs, txt, err := parseRanges(q.IPs)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		if me := net.ParseIP(clientIP(r)); len(rs) > 0 && !isServer(r) && (me == nil || !inRanges(me, rs)) {
			fail(w, 400, "would lock you out") // an admin on another PC must stay inside the range
			return
		}
		setAllowed(rs, txt)
		if err := saveSettings(); err != nil {
			fail(w, 500, "cannot save")
			return
		}
		log.Printf("allowed IP ranges now: %v (empty = everyone; the server itself always)", txt)
		writeJSON(w, map[string]any{"ok": true, "allow": txt})
		return
	case "pinreset": // forgotten secret-folder PIN: allow (name "on") or cancel (name "off") a reset by the owner
		u := userByID(q.ID)
		if u == nil || u.Level != lvlSecret {
			fail(w, 404, "not found")
			return
		}
		if q.Name == "off" {
			u.ResetUntil, u.ResetIPs = 0, nil
			log.Printf("PIN reset for secret folder %q cancelled by %s", u.Name, clientIP(r))
			break
		}
		if msg := pinResetBlocked(u); msg != "" {
			fail(w, http.StatusForbidden, msg)
			return
		}
		u.ResetUntil, u.ResetIPs = time.Now().Add(pinResetFor).Unix(), append([]string{}, u.IPs...)
		log.Printf("PIN reset for secret folder %q allowed by %s (owner's computer only, %v)", u.Name, clientIP(r), pinResetFor)
	case "shared": // who may open the all-units shared space: everyone, or chosen units (admins always)
		lim, ids := q.Name == "units", []string{}
		for _, id := range q.IPs { // unit ids, not IPs, for this op
			if u := userByID(id); u != nil && u.Kind == "unit" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		sharedLimited, sharedUnits = lim, ids
		if err := saveSettings(); err != nil {
			fail(w, 500, "cannot save")
			return
		}
		log.Printf("shared space of all units: limited=%v units=%v", lim, ids)
		writeJSON(w, map[string]any{"ok": true})
		return
	case "floor": // set the floor of several systems/units at once
		f, ok := cleanFloor(q.Floor)
		if !ok {
			fail(w, 400, "invalid floor")
			return
		}
		for _, id := range q.IPs { // ids, not IPs, for this op
			if u := userByID(id); u != nil {
				u.Floor = f
			}
		}
	case "prefix":
		p := strings.TrimSuffix(strings.TrimSpace(q.Name), ".")
		if p != "" {
			if normIP(p+".1") == "" || strings.Count(p, ".") != 2 {
				fail(w, 400, "invalid range")
				return
			}
			p = strings.TrimSuffix(normIP(p+".1"), "1")
		}
		netPrefix = p
		if err := saveSettings(); err != nil {
			fail(w, 500, "cannot save")
			return
		}
		writeJSON(w, map[string]any{"ok": true, "prefix": ipPrefix()})
		return
	case "title":
		t := strings.TrimSpace(q.Name)
		if len([]rune(t)) > 60 {
			fail(w, 400, "invalid name")
			return
		}
		unitTitle = t
		if u := userByID(q.ID); u != nil && u.Kind == "unit" {
			inboxUnit = u.ID
		} else {
			inboxUnit = ""
		}
		if err := saveSettings(); err != nil {
			fail(w, 500, "cannot save")
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
		return
	case "save":
		name := strings.TrimSpace(q.Name)
		if name == "" || len([]rune(name)) > 60 {
			fail(w, 400, "invalid name")
			return
		}
		if u := userByID(q.ID); u != nil {
			q.Kind = u.Kind // the kind never changes
		}
		var ips []string
		for _, s := range q.IPs {
			ip := normIP(s)
			if ip == "" {
				fail(w, 400, "invalid ip: "+s)
				return
			}
			if o := userByIP(ip); q.Kind != "unit" && o != nil && o.ID != q.ID {
				fail(w, 400, "ip already used by "+o.Name)
				return
			}
			if !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			fail(w, 400, "ip required")
			return
		}
		kind := ""
		if q.Kind == "unit" {
			kind = "unit"
		}
		floor, ok := cleanFloor(q.Floor)
		if !ok {
			fail(w, 400, "invalid floor")
			return
		}
		old := userByID(q.ID)
		level := lvlNormal
		if old != nil {
			level = old.Level
		}
		if q.Level != nil {
			level = *q.Level
		}
		if msg := adminLevelCheck(r, old, level, ips); msg != "" {
			fail(w, http.StatusForbidden, msg)
			return
		}
		if old != nil {
			if old.Level == lvlSecret && !sameIPs(old.IPs, ips) { // new IPs cancel a PIN reset and delay the next one
				old.IPAt, old.ResetUntil, old.ResetIPs = time.Now().Unix(), 0, nil
				log.Printf("secret folder %q moved to IPs %v by %s", old.Name, ips, clientIP(r))
			}
			old.Name, old.IPs, old.Floor, old.Level = name, ips, floor, level
		} else {
			users = append(users, user{ID: strings.ToLower(idEnc.EncodeToString(randBytes(5))), Name: name, IPs: ips, Kind: kind, Floor: floor, Level: level})
		}
	case "del":
		u := userByID(q.ID)
		if u == nil {
			fail(w, 404, "not found")
			return
		}
		if es, err := listDir(privRoot(u.ID)); err == nil && len(es) > 0 {
			fail(w, 400, "folder not empty")
			return
		}
		os.RemoveAll(privRoot(u.ID))
		for i := range users {
			if users[i].ID == q.ID {
				users = append(users[:i], users[i+1:]...)
				break
			}
		}
	default:
		fail(w, 400, "bad request")
		return
	}
	if err := saveUsers(); err != nil {
		fail(w, 500, "cannot save")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// rememberName stores the full name a person typed at login for their IP.
func rememberName(ip, name string) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || len([]rune(name)) > 60 {
		return
	}
	ip = normIP(ip)
	usersMu.Lock()
	defer usersMu.Unlock()
	if ipNames[ip] == name {
		return
	}
	ipNames[ip] = name
	saveSettings()
}
