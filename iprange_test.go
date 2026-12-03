package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseRanges(t *testing.T) {
	rs, txt, err := parseRanges([]string{"192.168.1.0/24", "10.0.0.5-90", "172.16.0.9", "192.168.7.*", "۱۰.۶.۰.", " 10.9.0.20 - 10.9.0.10 "})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.1.0/24", "10.0.0.5-10.0.0.90", "172.16.0.9", "192.168.7.0/24", "10.6.0.0/24", "10.9.0.10-10.9.0.20"}
	if len(txt) != len(want) {
		t.Fatalf("got %v", txt)
	}
	for i := range want {
		if txt[i] != want[i] {
			t.Errorf("entry %d: got %q want %q", i, txt[i], want[i])
		}
	}
	cases := map[string]bool{
		"192.168.1.0": true, "192.168.1.255": true, "192.168.2.1": false,
		"10.0.0.5": true, "10.0.0.90": true, "10.0.0.4": false, "10.0.0.91": false,
		"172.16.0.9": true, "172.16.0.10": false, "192.168.7.200": true,
		"10.6.0.72": true, "10.9.0.15": true, "10.9.0.21": false,
	}
	for ip, ok := range cases {
		if got := inRanges(parseIP(t, ip), rs); got != ok {
			t.Errorf("%s: got %v want %v", ip, got, ok)
		}
	}
	for _, bad := range []string{"abc", "10.0.0.300", "10.0.0.0/33", "10.0.0.1-::1", "1.2.3"} {
		if _, _, err := parseRanges([]string{bad}); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func parseIP(t *testing.T, s string) []byte {
	r, _, err := parseRange(s)
	if err != nil {
		t.Fatal(err)
	}
	return r.lo
}

func TestRangeMW(t *testing.T) {
	defer setAllowed(nil, nil)
	rs, txt, _ := parseRanges([]string{"10.6.0.0/24"})
	setAllowed(rs, txt)
	h := rangeMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for addr, code := range map[string]int{"10.6.0.72:5000": 204, "10.7.0.72:5000": 403, "127.0.0.1:5000": 204, "[::1]:5000": 204, "bogus": 403} {
		r := httptest.NewRequest("GET", "/login", nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code {
			t.Errorf("%s: got %d want %d", addr, w.Code, code)
		}
	}
	setAllowed(nil, nil) // empty list: everyone
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "8.8.8.8:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Errorf("empty list should allow everyone, got %d", w.Code)
	}
}
