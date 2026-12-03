package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appsyncServer(t *testing.T) (*httptest.Server, []byte) {
	t.Helper()
	dataBase = t.TempDir()
	encKey = randBytes(32)
	appsyncKey = nil
	code, err := setupAppsync(true)
	if err != nil || code == "" {
		t.Fatal(err)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(code, "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(appsyncPrefix, handleAppsync)
	srv := httptest.NewServer(secureMW(authMW(mux)))
	t.Cleanup(srv.Close)
	return srv, raw
}

func signedReq(t *testing.T, key []byte, base, method, p, machine string, body []byte, skew time.Duration) *http.Request {
	t.Helper()
	sum := sha256.Sum256(body)
	bh := hex.EncodeToString(sum[:])
	ts := fmt.Sprint(time.Now().Add(skew).Unix())
	nonce := newNonce()
	req, _ := http.NewRequest(method, base+p, bytes.NewReader(body))
	req.Header.Set("X-Sync-Machine", machine)
	req.Header.Set("X-Sync-Time", ts)
	req.Header.Set("X-Sync-Nonce", nonce)
	req.Header.Set("X-Sync-Body", bh)
	req.Header.Set("X-Sync-Sig", appsyncSig(key, method, p, machine, ts, nonce, bh))
	return req
}

func do(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

const mA, mB = "0123456789abcdef", "fedcba9876543210"

func TestAppsyncLayoutAndPairing(t *testing.T) {
	appsyncServer(t)
	for _, d := range []string{"updates/packages", "archive/staff", "archive/history", "machines"} {
		if !isDir(filepath.Join(appsyncRoot(), d)) {
			t.Fatalf("missing %s", d)
		}
	}
	saved := appsyncKey
	appsyncKey = nil
	if _, err := setupAppsync(false); err != nil || !bytes.Equal(appsyncKey, saved) {
		t.Fatalf("access key not reloaded: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(appsyncRoot(), "access.json"))
	if bytes.Contains(raw, []byte(hex.EncodeToString(saved))) {
		t.Fatal("auth key stored in plain text")
	}
}

func TestAppsyncPutGetList(t *testing.T) {
	srv, code := appsyncServer(t)
	auth, _ := appsyncKeys(code)
	body := []byte("sealed journal bytes")
	if st, b := do(t, signedReq(t, auth, srv.URL, "PUT", "/api/appsync/f/archive/staff/"+mA+".bin", mA, body, 0)); st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	st, b := do(t, signedReq(t, auth, srv.URL, "GET", "/api/appsync/f/archive/staff/"+mA+".bin", mB, nil, 0))
	if st != 200 || !bytes.Equal(b, body) {
		t.Fatalf("get: %d %q", st, b)
	}
	st, b = do(t, signedReq(t, auth, srv.URL, "GET", "/api/appsync/ls/archive/staff", mB, nil, 0))
	var ls struct{ Files []appsyncEntry }
	json.Unmarshal(b, &ls)
	sum := sha256.Sum256(body)
	if st != 200 || len(ls.Files) != 1 || ls.Files[0].Name != mA+".bin" || ls.Files[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("ls: %d %s", st, b)
	}
}

func TestAppsyncRefusals(t *testing.T) {
	srv, code := appsyncServer(t)
	auth, _ := appsyncKeys(code)
	cases := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"other machine's file", signedReq(t, auth, srv.URL, "PUT", "/api/appsync/f/archive/staff/"+mA+".bin", mB, []byte("x"), 0), 403},
		{"wrong key", signedReq(t, randBytes(32), srv.URL, "GET", "/api/appsync/ping", mA, nil, 0), 401},
		{"old clock", signedReq(t, auth, srv.URL, "GET", "/api/appsync/ping", mA, nil, -10*time.Minute), 401},
		{"outside the folder", signedReq(t, auth, srv.URL, "GET", "/api/appsync/f/archive/..%2F..%2Fvault.json", mA, nil, 0), 0},
		{"unknown file", signedReq(t, auth, srv.URL, "GET", "/api/appsync/f/access.json", mA, nil, 0), 404},
		{"unknown folder", signedReq(t, auth, srv.URL, "GET", "/api/appsync/ls/updates", mA, nil, 0), 404},
	}
	for _, c := range cases {
		if st, b := do(t, c.req); st != c.want && !(c.want == 0 && st >= 400) {
			t.Errorf("%s: got %d %s, want %d", c.name, st, b, c.want)
		}
	}
	// a body that is not the signed one
	req := signedReq(t, auth, srv.URL, "PUT", "/api/appsync/f/archive/history/"+mA+".bin", mA, []byte("signed"), 0)
	req.Body = io.NopCloser(strings.NewReader("swapped"))
	req.ContentLength = 7
	if st, _ := do(t, req); st != 400 {
		t.Errorf("swapped body: %d", st)
	}
	// replay
	req = signedReq(t, auth, srv.URL, "GET", "/api/appsync/ping", mA, nil, 0)
	req2 := req.Clone(req.Context())
	if st, _ := do(t, req); st != 200 {
		t.Fatalf("ping: %d", st)
	}
	if st, _ := do(t, req2); st != 401 {
		t.Errorf("replay accepted: %d", st)
	}
	// the browser API stays behind the login
	if res, _ := http.Get(srv.URL + "/api/list"); res.StatusCode != 401 {
		t.Errorf("/api/list without login: %d", res.StatusCode)
	}
}

func TestAppsyncKeepsPrevious(t *testing.T) {
	srv, code := appsyncServer(t)
	auth, _ := appsyncKeys(code)
	for _, s := range []string{"one", "two"} {
		if st, b := do(t, signedReq(t, auth, srv.URL, "PUT", "/api/appsync/f/machines/"+mA+".json", mA, []byte(s), 0)); st != 200 {
			t.Fatalf("%d %s", st, b)
		}
	}
	prev, _ := os.ReadFile(filepath.Join(appsyncRoot(), "machines", mA+".json.prev"))
	if string(prev) != "one" {
		t.Fatalf("prev = %q", prev)
	}
}

func TestAppsyncPairCodeVector(t *testing.T) {
	// the same vector is checked in bazresi tests/test_office_sync.py
	code := make([]byte, 20)
	for i := range code {
		code[i] = byte(i)
	}
	auth, data := appsyncKeys(code)
	if formatPairCode(code) != "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT" {
		t.Fatal(formatPairCode(code))
	}
	sig := appsyncSig(auth, "GET", "/api/appsync/ping", mA, "1700000000", strings.Repeat("0", 32), strings.Repeat("e", 64))
	t.Logf("auth=%x data=%x sig=%s", auth, data, sig)
}

func TestAppsyncPerAppFolders(t *testing.T) {
	srv, code := appsyncServer(t)
	auth, _ := appsyncKeys(code)
	body := []byte("finance journal")
	p := "/api/appsync/f/apps/FinanceAssistant/archive/staff/" + mA + ".bin"
	if st, b := do(t, signedReq(t, auth, srv.URL, "PUT", p, mA, body, 0)); st != 200 {
		t.Fatalf("put: %d %s", st, b)
	}
	if _, err := os.Stat(filepath.Join(appsyncRoot(), "apps", "FinanceAssistant", "archive", "staff", mA+".bin")); err != nil {
		t.Fatal("not stored under apps/FinanceAssistant")
	}
	if st, _ := do(t, signedReq(t, auth, srv.URL, "PUT", p, mB, body, 0)); st == 200 {
		t.Fatal("another machine wrote my file in an app folder")
	}
	st, b := do(t, signedReq(t, auth, srv.URL, "GET", "/api/appsync/ls/apps/FinanceAssistant/archive/staff", mB, nil, 0))
	if st != 200 || !bytes.Contains(b, []byte(mA+".bin")) {
		t.Fatalf("ls app: %d %s", st, b)
	}
	st, b = do(t, signedReq(t, auth, srv.URL, "GET", "/api/appsync/ls/archive/staff", mB, nil, 0))
	if st != 200 || bytes.Contains(b, []byte(mA+".bin")) {
		t.Fatalf("app file leaked into the root: %d %s", st, b)
	}
	for _, bad := range []string{"apps/../archive/staff/" + mA + ".bin", "apps/x/archive/staff/" + mA + ".bin", "apps/Fin.ance/archive/staff/" + mA + ".bin", "apps/FinanceAssistant/access.json"} {
		if full, _ := appsyncPath(bad); full != "" {
			t.Fatalf("%s accepted", bad)
		}
	}
}
