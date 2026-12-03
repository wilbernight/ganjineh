package main

// Access to the shared space of all units (the common folder at "/").
// By default everyone who logs in may use it. The admin can limit it to
// chosen units: then only computers that are members of one of those units
// (and admins) can list, download, upload or change anything there, on the
// web page and over FTP. Each unit's own shared folder is separate and is
// always members-only (see canOpenSpace).

import (
	"net"
	"net/http"
	"slices"
)

var (
	sharedLimited bool     // false = everyone; true = only sharedUnits members (and admins)
	sharedUnits   []string // ids of the units allowed when limited
)

// sharedAllowedFor decides for one IP (usersMu held).
func sharedAllowedFor(ip string, admin bool) bool {
	if !sharedLimited || admin {
		return true
	}
	for _, id := range sharedUnits {
		if u := userByID(id); u != nil && u.Kind == "unit" && u.has(ip) {
			return true
		}
	}
	return false
}

// canOpenShared: for a web request (usersMu held).
func canOpenShared(r *http.Request) bool {
	return sharedAllowedFor(normIP(clientIP(r)), isAdmin(r))
}

// sharedAllowedIP: for FTP sessions, which only know the IP (takes usersMu).
func sharedAllowedIP(ip string) bool {
	ip = normIP(ip)
	admin := false
	if p := net.ParseIP(ip); p != nil && (p.IsLoopback() || localIPs[p.String()]) {
		admin = true
	} else {
		adminMu.RLock()
		admin = slices.Contains(adminIPs, ip)
		adminMu.RUnlock()
	}
	usersMu.Lock()
	defer usersMu.Unlock()
	return sharedAllowedFor(ip, admin)
}
