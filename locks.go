package main

// Password on a single file or folder, inside a unit's shared folder or a
// personal folder (never in the shared space of all units or the inbox).
// A locked item can only be listed, downloaded, zipped, renamed or written
// into after its password is entered in the current login; this holds for
// everyone, admins and the server computer included. Locked items (and
// folders that contain one) cannot be deleted until the password is removed,
// so they never reach the recycle bin unprotected.
//
// Only a member/owner of that folder can put a password on an item. Anyone
// who can open the folder and knows the password can open it or remove the
// password. A forgotten item password cannot be recovered from the program.
//
// The list (physical path -> scrypt hash) is stored encrypted in locks.json.
// Keys are physical paths below the data folder: those are derived from the
// real names with the secret name key, so "Report.pdf" vs "report.pdf"
// cannot be used to get around a lock.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type itemLock struct {
	Hash string `json:"hash"`
	By   string `json:"by"` // IP that set it
	At   int64  `json:"at"`
}

var (
	locksMu sync.Mutex
	locks   = map[string]itemLock{}

	errItemLocked = errors.New("item locked")
)

func locksPath() string { return filepath.Join(dataBase, "locks.json") }

func loadLocks() {
	locksMu.Lock()
	defer locksMu.Unlock()
	b, err := os.ReadFile(locksPath())
	if err != nil {
		return
	}
	var f usersFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	ct, _ := base64.StdEncoding.DecodeString(f.Data)
	pt, err := unseal(usersKey, ct, []byte("locks"))
	if err != nil {
		log.Printf("!! locks.json cannot be read: %v", err)
		return
	}
	m := map[string]itemLock{}
	if json.Unmarshal(pt, &m) == nil {
		locks = m
	}
}

// saveLocks is called with locksMu held.
func saveLocks() error {
	pt, _ := json.Marshal(locks)
	b, _ := json.Marshal(usersFile{V: 1, Data: base64.StdEncoding.EncodeToString(seal(usersKey, pt, []byte("locks")))})
	tmp := locksPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, locksPath())
}

func lockKey(full string) string {
	rel, err := filepath.Rel(dataBase, full)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

func itemUnlocked(r *http.Request, key string) bool { return pinUnlocked(r, "f:"+key) }

// checkItemLocks: full (inside the space rooted at sr) and every folder above
// it up to sr must be open in this login. Returns errItemLocked if not.
func checkItemLocks(r *http.Request, full, sr string) error {
	locksMu.Lock()
	n := len(locks)
	locksMu.Unlock()
	if n == 0 {
		return nil
	}
	for p := full; len(p) > len(sr) && strings.HasPrefix(p, sr); p = filepath.Dir(p) {
		k := lockKey(p)
		locksMu.Lock()
		_, on := locks[k]
		locksMu.Unlock()
		if on && !itemUnlocked(r, k) {
			return errItemLocked
		}
	}
	return nil
}

// lockState of one entry for the listing: locked at all, and open in this login.
func lockState(r *http.Request, full string) (locked, open bool) {
	k := lockKey(full)
	locksMu.Lock()
	_, locked = locks[k]
	locksMu.Unlock()
	return locked, locked && itemUnlocked(r, k)
}

// hasLocksIn: full or anything below it has a password.
func hasLocksIn(full string) bool {
	k := lockKey(full)
	locksMu.Lock()
	defer locksMu.Unlock()
	for x := range locks {
		if x == k || strings.HasPrefix(x, k+"/") {
			return true
		}
	}
	return false
}

// moveLocks rewrites keys after a rename of oldFull to newFull; items this
// login had opened stay open under their new name.
func moveLocks(r *http.Request, oldFull, newFull string) {
	moveUnlocks(r, "f:"+lockKey(oldFull), "f:"+lockKey(newFull))
	ok, nk := lockKey(oldFull), lockKey(newFull)
	locksMu.Lock()
	defer locksMu.Unlock()
	changed := false
	for x, l := range locks {
		if x == ok || strings.HasPrefix(x, ok+"/") {
			delete(locks, x)
			locks[nk+strings.TrimPrefix(x, ok)] = l
			changed = true
		}
	}
	if changed {
		if err := saveLocks(); err != nil {
			log.Printf("!! cannot save locks: %v", err)
		}
	}
}

func moveUnlocks(r *http.Request, oldK, newK string) {
	mu.Lock()
	defer mu.Unlock()
	s := sessionOf(r)
	if s == nil {
		return
	}
	for x := range s.unlocked {
		if x == oldK || strings.HasPrefix(x, oldK+"/") {
			delete(s.unlocked, x)
			s.unlocked[newK+strings.TrimPrefix(x, oldK)] = true
		}
	}
}

// handleItemLock: POST {op:"set"|"unlock"|"lock"|"remove", path, pin}.
func handleItemLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var q struct {
		Op   string `json:"op"`
		Path string `json:"path"`
		Pin  string `json:"pin"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
		fail(w, 400, "bad request")
		return
	}
	clean := path.Clean("/" + strings.ReplaceAll(q.Path, "\\", "/"))
	id, rest, _ := strings.Cut(strings.TrimPrefix(clean, "/:"), "/")
	if !strings.HasPrefix(clean, "/:") || id == inboxID || rest == "" {
		fail(w, 400, "only in unit or personal folders") // not in the shared space of all units
		return
	}
	full, sr, err := resolveRaw(r, clean, accRead)
	if err != nil {
		resolveFail(w, err)
		return
	}
	if !exists(full) {
		fail(w, 404, "not found")
		return
	}
	if err := checkItemLocks(r, filepath.Dir(full), sr); err != nil { // folders above must be open first
		resolveFail(w, err)
		return
	}
	k := lockKey(full)
	locksMu.Lock()
	cur, locked := locks[k]
	locksMu.Unlock()
	switch q.Op {
	case "lock":
		setUnlocked(r, "f:"+k, false)
		writeJSON(w, map[string]bool{"ok": true})
		return
	case "set":
		if readOnly {
			fail(w, 405, "read-only")
			return
		}
		usersMu.Lock()
		u := userByID(id)
		owner := u != nil && isOwner(r, u)
		usersMu.Unlock()
		if !owner {
			fail(w, http.StatusForbidden, "owner only")
			return
		}
		if locked {
			fail(w, 400, "already locked")
			return
		}
		if !validPin(q.Pin) {
			fail(w, 400, "invalid pin")
			return
		}
		h := hashPin(q.Pin)
		locksMu.Lock()
		if _, again := locks[k]; again {
			locksMu.Unlock()
			fail(w, 400, "already locked")
			return
		}
		locks[k] = itemLock{Hash: h, By: normIP(clientIP(r)), At: time.Now().Unix()}
		err := saveLocks()
		locksMu.Unlock()
		if err != nil {
			fail(w, 500, "cannot save")
			return
		}
		setUnlocked(r, "f:"+k, false)
		log.Printf("password set on %q by %s", clean, clientIP(r))
		writeJSON(w, map[string]bool{"ok": true})
		return
	case "unlock", "remove":
	default:
		fail(w, 400, "bad request")
		return
	}
	if !locked {
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	mu.Lock()
	blocked, wait := loginBlocked(r)
	mu.Unlock()
	if blocked {
		fail(w, http.StatusTooManyRequests, fmt.Sprintf("locked:%d", wait))
		return
	}
	if !checkPin(cur.Hash, q.Pin) {
		mu.Lock()
		loginFailed(r) // same per-computer lock as wrong login codes
		mu.Unlock()
		log.Printf("!! wrong password for %q from %s", clean, clientIP(r))
		fail(w, http.StatusForbidden, "wrong pin")
		return
	}
	if q.Op == "unlock" {
		setUnlocked(r, "f:"+k, true)
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if readOnly {
		fail(w, 405, "read-only")
		return
	}
	locksMu.Lock()
	if l, ok := locks[k]; !ok || l.Hash != cur.Hash {
		locksMu.Unlock()
		fail(w, http.StatusConflict, "changed, try again")
		return
	}
	delete(locks, k)
	err = saveLocks()
	locksMu.Unlock()
	if err != nil {
		fail(w, 500, "cannot save")
		return
	}
	setUnlocked(r, "f:"+k, false)
	log.Printf("password removed from %q by %s", clean, clientIP(r))
	writeJSON(w, map[string]bool{"ok": true})
}
