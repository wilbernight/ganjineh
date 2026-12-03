package main

// Allowed IP ranges: when the admin sets one or more ranges, computers whose
// IP is outside all of them cannot reach the server at all — not the login
// page, not the send page, not the sync API, not FTP. Their connection is
// closed right after it is accepted (direct ports) or answered 403 (http.sys).
//   - The server computer itself (localhost and its own LAN IPs) is always
//     allowed, so the admin can never lock themselves out of the server PC.
//   - An empty list means no limit (everyone on the network may connect).
//   - Accepted forms, one per entry:
//       192.168.1.0/24          CIDR
//       192.168.1.10-192.168.1.90   a from-to range
//       192.168.1.10-90         short from-to range (last part only)
//       192.168.1.  or  192.168.1.*   the whole /24
//       192.168.1.25            one computer

import (
	"bytes"
	"errors"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type ipRange struct{ lo, hi net.IP } // both 16-byte form, inclusive

var (
	allowMu     sync.RWMutex
	allowText   []string  // as saved (normalized), shown in the settings
	allowRanges []ipRange // parsed form of allowText

	deniedMu   sync.Mutex
	deniedSeen = map[string]time.Time{} // ip -> last time it was logged
)

// parseRange turns one entry into an inclusive range and its normalized text.
func parseRange(s string) (ipRange, string, error) {
	s = strings.TrimSpace(fixDigitsGo(s))
	bad := errors.New("invalid range: " + s)
	if s == "" {
		return ipRange{}, "", bad
	}
	if strings.HasSuffix(s, ".*") {
		s = strings.TrimSuffix(s, "*")
	}
	if strings.HasSuffix(s, ".") && strings.Count(s, ".") == 3 { // "192.168.1." = the /24
		s += "0/24"
	}
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return ipRange{}, "", bad
		}
		lo := n.IP.To16()
		hi := make(net.IP, len(lo))
		mask := n.Mask
		if len(mask) == net.IPv4len {
			mask = append(net.CIDRMask(96, 128)[:12:12], mask...)
		}
		for i := range lo {
			hi[i] = lo[i] | ^mask[i]
		}
		return ipRange{lo, hi}, n.String(), nil
	}
	if a, b, ok := strings.Cut(s, "-"); ok {
		a, b = strings.TrimSpace(a), strings.TrimSpace(b)
		lo := net.ParseIP(a)
		if lo == nil {
			return ipRange{}, "", bad
		}
		if !strings.Contains(b, ".") && !strings.Contains(b, ":") && lo.To4() != nil { // "10.0.0.5-90"
			i := strings.LastIndex(a, ".")
			b = a[:i+1] + b
		}
		hi := net.ParseIP(b)
		if hi == nil || (lo.To4() == nil) != (hi.To4() == nil) {
			return ipRange{}, "", bad
		}
		if bytes.Compare(lo.To16(), hi.To16()) > 0 {
			lo, hi = hi, lo
		}
		return ipRange{lo.To16(), hi.To16()}, normIP(lo.String()) + "-" + normIP(hi.String()), nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ipRange{}, "", bad
	}
	return ipRange{ip.To16(), ip.To16()}, normIP(s), nil
}

// fixDigitsGo turns Persian/Arabic digits and the Persian decimal mark into ASCII.
func fixDigitsGo(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c >= '۰' && c <= '۹':
			return '0' + c - '۰'
		case c >= '٠' && c <= '٩':
			return '0' + c - '٠'
		case c == '٫':
			return '.'
		}
		return c
	}, s)
}

var reDash = regexp.MustCompile(`\s*[-–—]\s*`)

// parseRanges parses a whole list; duplicates are dropped.
func parseRanges(list []string) ([]ipRange, []string, error) {
	var rs []ipRange
	var txt []string
	for _, raw := range list {
		raw = reDash.ReplaceAllString(raw, "-") // "10.0.0.1 - 10.0.0.9"
		for _, s := range strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == '،' || c == ';' || c == '\n' || c == ' ' }) {
			r, t, err := parseRange(s)
			if err != nil {
				return nil, nil, err
			}
			dup := false
			for _, x := range txt {
				if x == t {
					dup = true
				}
			}
			if !dup {
				rs, txt = append(rs, r), append(txt, t)
			}
		}
	}
	if len(txt) > 200 {
		return nil, nil, errors.New("too many ranges")
	}
	return rs, txt, nil
}

func inRanges(ip net.IP, rs []ipRange) bool {
	v := ip.To16()
	for _, r := range rs {
		if bytes.Compare(v, r.lo) >= 0 && bytes.Compare(v, r.hi) <= 0 {
			return true
		}
	}
	return false
}

// setAllowed replaces the allowed list (already validated by parseRanges).
func setAllowed(rs []ipRange, txt []string) {
	allowMu.Lock()
	allowRanges, allowText = rs, txt
	allowMu.Unlock()
}

func allowedList() []string {
	allowMu.RLock()
	defer allowMu.RUnlock()
	return append([]string{}, allowText...)
}

// ipAllowed reports whether a computer with this IP may connect at all.
func ipAllowed(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || localIPs[normIP(s)] || localIPs[ip.String()] {
		return true // the server computer itself is never locked out
	}
	allowMu.RLock()
	defer allowMu.RUnlock()
	if len(allowRanges) == 0 {
		return true
	}
	return inRanges(ip, allowRanges)
}

// connAllowed checks the remote end of a raw connection.
func connAllowed(c net.Conn) bool {
	h, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	if ipAllowed(h) {
		return true
	}
	noteDenied(h)
	return false
}

// noteDenied logs a refused computer at most once a minute.
func noteDenied(ip string) {
	deniedMu.Lock()
	defer deniedMu.Unlock()
	if t, ok := deniedSeen[ip]; ok && time.Since(t) < time.Minute {
		return
	}
	if len(deniedSeen) > 4096 {
		clear(deniedSeen)
	}
	deniedSeen[ip] = time.Now()
	log.Printf("!! refused %s: outside the allowed IP range", ip)
}

// rangeMW is the outermost layer: nothing is served to a computer outside
// the allowed ranges.
func rangeMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ipAllowed(clientIP(r)) {
			noteDenied(clientIP(r))
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("403 - this computer is not allowed to use this server"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
