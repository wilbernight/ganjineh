package main

// Confidentiality levels of private folders (people and units):
//   - normal (0):       the owner and every admin can open it (as before).
//   - confidential (1): the owner and the server computer only; admins on
//     other computers cannot. Only the server computer may lower it or move
//     it to other IPs (otherwise an admin could give it their own IP).
//   - secret (2):       the owner only, and only after entering the folder
//     PIN in the current login. Nobody else can open it — not admins, not the
//     server computer. Only the owner can make a folder secret (they choose
//     the PIN), change the PIN or lower the level, and doing so needs the
//     current PIN. The admin can still rename it or change its IPs (e.g. new
//     DHCP address): without the PIN that gives no access.
// Everyone may still SEND files into any folder (write only), as before.
// Files deleted inside a confidential/secret folder do not show in the
// recycle bin of anyone who cannot open that folder.
//
// Limit (stated honestly): this is enforced by the server program. Files
// are encrypted with the server's master key, so someone who has the
// server's password AND the data folder could still decrypt them offline.

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

const (
	lvlNormal       = 0
	lvlConfidential = 1
	lvlSecret       = 2
)

var errLocked = errors.New("folder locked")

// Forgotten PIN: an admin can allow a reset (users op "pinreset"); then the
// owner's own computer may set a new PIN without the old one, for
// pinResetFor. The admin never learns or sets the PIN. So that an admin
// cannot move the folder to their own IP and reset it, the permission is
// tied to the folder's IPs at that moment (any change cancels it), and it
// cannot be given within pinResetWait after the IPs of the folder changed.
const (
	pinResetFor  = 24 * time.Hour
	pinResetWait = 7 * 24 * time.Hour
)

// pinResetBlocked: why a reset may not be allowed now ("" = it may), usersMu held.
func pinResetBlocked(u *user) string {
	if u.IPAt > 0 && time.Since(time.Unix(u.IPAt, 0)) < pinResetWait {
		return fmt.Sprintf("ips changed:%d", int64(pinResetWait.Seconds())-int64(time.Since(time.Unix(u.IPAt, 0)).Seconds()))
	}
	return ""
}

// pinResetOpen: the owner may set a new PIN now (usersMu held).
func pinResetOpen(u *user) bool {
	return u.Level == lvlSecret && u.ResetUntil > time.Now().Unix() && sameIPs(u.IPs, u.ResetIPs)
}

// hashPin: "salt$key", both base64 (scrypt N=2^15, r=8, p=1).
func hashPin(pin string) string {
	salt := randBytes(16)
	k, err := scrypt.Key([]byte(pin), salt, 1<<15, 8, 1, 32)
	if err != nil {
		panic(err)
	}
	return base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(k)
}

func checkPin(stored, pin string) bool {
	s, k, ok := strings.Cut(stored, "$")
	if !ok {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(s)
	want, err2 := base64.RawStdEncoding.DecodeString(k)
	if err1 != nil || err2 != nil || len(want) != 32 {
		return false
	}
	got, err := scrypt.Key([]byte(pin), salt, 1<<15, 8, 1, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func validPin(p string) bool { n := len([]rune(p)); return n >= 4 && n <= 64 }

// sessionOf returns the login of this request (mu held by caller).
func sessionOf(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	s := sessions[c.Value]
	if s == nil || s.ip != normIP(clientIP(r)) || time.Now().After(s.exp) {
		return nil
	}
	return s
}

// pinUnlocked: the PIN of folder id was entered in this login.
func pinUnlocked(r *http.Request, id string) bool {
	mu.Lock()
	defer mu.Unlock()
	s := sessionOf(r)
	return s != nil && s.unlocked[id]
}

func setUnlocked(r *http.Request, id string, on bool) {
	mu.Lock()
	defer mu.Unlock()
	if s := sessionOf(r); s != nil {
		if on {
			if s.unlocked == nil {
				s.unlocked = map[string]bool{}
			}
			s.unlocked[id] = true
		} else {
			delete(s.unlocked, id)
		}
	}
}

func sameIPs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// adminLevelCheck: what an admin (settings page) may do with a folder's level
// and IPs. "" = allowed, else the reason (usersMu held).
func adminLevelCheck(r *http.Request, old *user, level int, ips []string) string {
	if level < lvlNormal || level > lvlSecret {
		return "invalid level"
	}
	if old == nil {
		if level == lvlSecret {
			return "owner only" // the owner picks the PIN
		}
		return ""
	}
	if old.Level == lvlSecret {
		if level != lvlSecret {
			return "owner only"
		}
		return "" // new IPs / name are harmless: the PIN still guards it
	}
	if level == lvlSecret {
		return "owner only"
	}
	if old.Level == lvlConfidential && !isServer(r) && (level != lvlConfidential || !sameIPs(old.IPs, ips)) {
		return "server only"
	}
	return ""
}

// handleSecret: POST, the folder's owner only.
//
//	{op:"unlock", id, pin}                 open a secret folder in this login
//	{op:"lock", id}                        close it again
//	{op:"level", id, level, pin, newPin}   change the level / PIN
//	                                       (pin = current PIN when it is secret now)
//	{op:"reset", id, newPin}               new PIN without the old one, only while
//	                                       an admin allowed it (forgotten PIN)
func handleSecret(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var q struct {
		Op     string `json:"op"`
		ID     string `json:"id"`
		Pin    string `json:"pin"`
		NewPin string `json:"newPin"`
		Level  int    `json:"level"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
		fail(w, 400, "bad request")
		return
	}
	usersMu.Lock()
	u := userByID(q.ID)
	if u == nil || !isOwner(r, u) {
		usersMu.Unlock()
		fail(w, http.StatusForbidden, "owner only")
		return
	}
	curLevel, curPin, name := u.Level, u.Pin, u.Name
	if q.Op == "reset" {
		if !pinResetOpen(u) {
			usersMu.Unlock()
			fail(w, http.StatusForbidden, "reset not allowed")
			return
		}
		if !validPin(q.NewPin) {
			usersMu.Unlock()
			fail(w, 400, "invalid pin")
			return
		}
		usersMu.Unlock()
		h := hashPin(q.NewPin) // slow (scrypt): outside the lock
		usersMu.Lock()
		u = userByID(q.ID)
		if u == nil || !isOwner(r, u) || !pinResetOpen(u) || u.Pin != curPin {
			usersMu.Unlock()
			fail(w, http.StatusConflict, "changed, try again")
			return
		}
		u.Pin, u.ResetUntil, u.ResetIPs = h, 0, nil
		err := saveUsers()
		usersMu.Unlock()
		if err != nil {
			fail(w, 500, "cannot save")
			return
		}
		setUnlocked(r, q.ID, true)
		log.Printf("secret folder %q: new PIN set by its owner %s after an admin-allowed reset", name, clientIP(r))
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	usersMu.Unlock()

	if q.Op == "lock" {
		setUnlocked(r, q.ID, false)
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	needPin := curLevel == lvlSecret && (q.Op == "unlock" || q.Op == "level")
	if q.Op != "unlock" && q.Op != "level" {
		fail(w, 400, "bad request")
		return
	}
	if q.Op == "unlock" && curLevel != lvlSecret {
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if needPin {
		mu.Lock()
		blocked, wait := loginBlocked(r)
		mu.Unlock()
		if blocked {
			fail(w, http.StatusTooManyRequests, fmt.Sprintf("locked:%d", wait))
			return
		}
		if !checkPin(curPin, q.Pin) {
			mu.Lock()
			loginFailed(r) // same per-computer lock as wrong login codes
			mu.Unlock()
			log.Printf("!! wrong folder PIN for %q from %s", name, clientIP(r))
			fail(w, http.StatusForbidden, "wrong pin")
			return
		}
	}
	if q.Op == "unlock" {
		setUnlocked(r, q.ID, true)
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	// change level
	if q.Level < lvlNormal || q.Level > lvlSecret {
		fail(w, 400, "invalid level")
		return
	}
	newHash := ""
	if q.Level == lvlSecret {
		switch {
		case q.NewPin != "":
			if !validPin(q.NewPin) {
				fail(w, 400, "invalid pin")
				return
			}
			newHash = hashPin(q.NewPin)
		case curLevel == lvlSecret:
			newHash = curPin // stays secret with the same PIN
		default:
			fail(w, 400, "invalid pin")
			return
		}
	}
	usersMu.Lock()
	u = userByID(q.ID)
	if u == nil || u.Level != curLevel || u.Pin != curPin { // changed meanwhile
		usersMu.Unlock()
		fail(w, http.StatusConflict, "changed, try again")
		return
	}
	u.Level, u.Pin, u.ResetUntil, u.ResetIPs = q.Level, newHash, 0, nil
	err := saveUsers()
	usersMu.Unlock()
	if err != nil {
		fail(w, 500, "cannot save")
		return
	}
	setUnlocked(r, q.ID, q.Level == lvlSecret)
	log.Printf("folder %q: confidentiality level %d -> %d (by its owner %s)", name, curLevel, q.Level, clientIP(r))
	writeJSON(w, map[string]any{"ok": true, "level": q.Level})
}

// trashVisible: may this request see/restore a recycle-bin item that came
// from logical folder orig (usersMu NOT held)?
func trashVisible(r *http.Request, orig string) bool {
	if !strings.HasPrefix(orig, "/:") {
		return true
	}
	id, _, _ := strings.Cut(orig[2:], "/")
	if id == inboxID {
		return true
	}
	usersMu.Lock()
	defer usersMu.Unlock()
	u := userByID(id)
	if u == nil || u.Level == lvlNormal {
		return true
	}
	return canOpenSpace(r, u)
}
