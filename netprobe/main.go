// NetProbe: run it on BOTH computers at the same time. Each copy listens on
// many TCP/UDP ports and, at the same time, tries to reach the other
// computer on all of them (plus ping, SMB, proxy and firewall checks).
// It writes a report file that shows exactly which ways work in each
// direction. It changes no settings; it only reads them.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.1"

var tcpPorts = []int{
	20, 21, 22, 23, 25, 53, 80, 81, 82, 88, 110, 111, 135, 139, 143, 389, 443, 445,
	465, 515, 548, 554, 587, 631, 636, 873, 990, 993, 995, 1080, 1194, 1433, 1434,
	1521, 1701, 1723, 1883, 2049, 2121, 2222, 3000, 3128, 3268, 3306, 3389, 3690,
	4443, 4444, 5000, 5001, 5060, 5222, 5357, 5432, 5555, 5800, 5900, 5985, 5986,
	6000, 6379, 7070, 8000, 8008, 8009, 8010, 8080, 8081, 8082, 8088, 8090, 8180,
	8443, 8888, 9000, 9090, 9100, 9200, 9443, 9999, 10000, 10443, 40123, 47001,
	49152, 50000, 50001, 50100, 55000, 60000,
}

var udpPorts = []int{53, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1900, 3702, 4500, 5353, 5355, 9100, 40123}

var runFor = 30 * time.Minute

type result struct {
	state  string // OURS, SERVICE, REFUSED, TIMEOUT, UNREACH, ERROR
	detail string
}

var (
	host, _              = os.Hostname()
	mu                   sync.Mutex
	inbound              = map[string]map[string]time.Time{} // "tcp/80" -> remote ip -> first seen
	listenOK, listenBusy []string
	best                 = map[string]result{} // "tcp/80" -> best result toward peer
)

func rank(s string) int {
	return map[string]int{"OURS": 6, "SERVICE": 5, "REFUSED": 3, "UNREACH": 2, "TIMEOUT": 1, "ERROR": 0}[s]
}

func main() {
	fmt.Println("==============================================")
	fmt.Println(" NetProbe v" + version + " - how can other computers reach this one?")
	fmt.Println(" 1) Keep this window open (it waits up to 30 minutes).")
	fmt.Println(" 2) On the OTHER computer run NetTest.bat (no admin needed)")
	fmt.Println("    or open NetTest.html in its browser.")
	fmt.Println(" 3) Come back and press Enter here. Send the report file(s).")
	fmt.Println("==============================================")
	if d, err := time.ParseDuration(os.Getenv("NETPROBE_TIME")); err == nil {
		runFor = d
	}
	ips := localIPs()
	fmt.Println(" This computer:", host, ips)
	stdin := bufio.NewReader(os.Stdin)

	peer := ""
	if len(os.Args) > 1 {
		peer = os.Args[1]
	}
	if peer == "" {
		def := ""
		for _, ip := range ips {
			if strings.HasPrefix(ip, "10.6.0.79/") {
				def = "10.6.0.143"
			} else if strings.HasPrefix(ip, "10.6.0.143/") {
				def = "10.6.0.79"
			}
		}
		fmt.Printf(" IP of the OTHER computer [%s]: ", def)
		line, _ := stdin.ReadString('\n')
		peer = strings.TrimSpace(line)
		if peer == "" {
			peer = def
		}
	}
	if net.ParseIP(peer) == nil {
		fmt.Println(" !! Not a valid IP:", peer)
		pause()
		return
	}

	tempRule = askTempRule(stdin)
	defer removeTempRule()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; removeTempRule(); os.Exit(1) }()

	startListeners()
	fmt.Printf(" Listening on %d TCP/UDP ports (%d busy: used by other programs).\n", len(listenOK), len(listenBusy))
	fmt.Println(" Now on the other computer run NetTest.bat, or open in its browser e.g.:")
	for _, ip := range ips {
		a := strings.Split(ip, "/")[0]
		fmt.Printf("   http://%s:8080   http://%s:9100   http://%s:3389   http://%s:5985\n", a, a, a, a)
	}
	fmt.Println(" Every connection that arrives is shown below. Press Enter to finish.")
	fmt.Println()

	sysInfo := ""
	infoDone := make(chan string, 1)
	go func() { infoDone <- collectSystem(peer) }()
	enter := make(chan bool, 1)
	go func() { stdin.ReadString('\n'); enter <- true }()

	start := time.Now()
	probeAt := []time.Duration{0, 2 * time.Minute, 10 * time.Minute}
	probing := make(chan bool, 1)
	path := ""
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	nextProbe := 0
	startProbe := func() {
		nextProbe++
		go func() {
			probeAll(peer)
			mu.Lock()
			o, sv, rf := 0, 0, 0
			for _, r := range best {
				switch r.state {
				case "OURS":
					o++
				case "SERVICE":
					sv++
				case "REFUSED":
					rf++
				}
			}
			mu.Unlock()
			fmt.Printf(" [%s] test toward %s: %d ports with a program, %d NetProbe, %d refused, rest no answer\n",
				time.Now().Format("15:04:05"), peer, sv, o, rf)
			probing <- true
		}()
	}
	startProbe()
loop:
	for {
		select {
		case <-enter:
			break loop
		case sysInfo = <-infoDone:
		case <-probing:
		case <-tick.C:
			if nextProbe < len(probeAt) && time.Since(start) >= probeAt[nextProbe] {
				startProbe()
			}
			if time.Since(start) >= runFor {
				break loop
			}
			path = writeReport(peer, ips, sysInfo)
		}
	}
	if sysInfo == "" {
		fmt.Println("\n Collecting system information (up to a minute)...")
		select {
		case sysInfo = <-infoDone:
		case <-time.After(90 * time.Second):
			sysInfo = "(system information timed out)"
		}
	}
	path = writeReport(peer, ips, sysInfo)
	removeTempRule()
	fmt.Println("\n==============================================")
	fmt.Println(" Report saved:", path)
	fmt.Println(" Send this file (and the NetTest file from the other computer).")
	fmt.Println("==============================================")
	pause()
}

var (
	tempRule   bool
	ruleName   = "NetProbe (temporary test)"
	ruleName2  = "NetProbe (temporary ping)"
	removeOnce sync.Once
)

func isAdmin() bool {
	return runtime.GOOS == "windows" && exec.Command("net", "session").Run() == nil
}

// askTempRule: as administrator, optionally allow NetProbe in Windows
// Firewall for the test only. The rules are removed when NetProbe ends.
func askTempRule(in *bufio.Reader) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()
	exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName2).Run()
	if !isAdmin() {
		fmt.Println(" (Not running as administrator: Windows Firewall of THIS computer stays as it is.")
		fmt.Println("  To also test with the firewall opened for this test: right-click > Run as administrator.)")
		fmt.Println(" If Windows shows a firewall popup now, press Cancel.")
		return false
	}
	fmt.Print(" Allow NetProbe in Windows Firewall during this test only? (removed at the end) [Y/n]: ")
	a, _ := in.ReadString('\n')
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(a)), "n") {
		return false
	}
	exe, _ := os.Executable()
	e1 := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name="+ruleName, "dir=in", "action=allow",
		"program="+exe, "enable=yes", "profile=any").Run()
	exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name="+ruleName2, "dir=in", "action=allow",
		"protocol=icmpv4:8,any", "profile=any").Run()
	if e1 != nil {
		fmt.Println(" !! Could not add the temporary rule:", e1)
		return false
	}
	fmt.Println(" Temporary firewall rules added (NetProbe + ping).")
	return true
}

func removeTempRule() {
	if !tempRule {
		return
	}
	removeOnce.Do(func() {
		exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()
		exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName2).Run()
		fmt.Println(" Temporary firewall rules removed.")
	})
}

func pause() {
	fmt.Println("\nPress Enter to exit...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

func localIPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			out = append(out, n.String())
		}
	}
	return out
}

/* ---------- listeners ---------- */

func addInbound(key, ip string) {
	mu.Lock()
	defer mu.Unlock()
	if inbound[key] == nil {
		inbound[key] = map[string]time.Time{}
	}
	if _, ok := inbound[key][ip]; !ok {
		inbound[key][ip] = time.Now()
		if !net.ParseIP(ip).IsLoopback() {
			fmt.Printf(" [%s] <- %s reached this computer on %s\n", time.Now().Format("15:04:05"), ip, key)
		}
	}
}

func startListeners() {
	for _, p := range tcpPorts {
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
		key := fmt.Sprintf("tcp/%d", p)
		if err != nil {
			listenBusy = append(listenBusy, key)
			continue
		}
		listenOK = append(listenOK, key)
		go func(p int, ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handleTCP(c, p)
			}
		}(p, ln)
	}
	for _, p := range udpPorts {
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		key := fmt.Sprintf("udp/%d", p)
		if err != nil {
			listenBusy = append(listenBusy, key)
			continue
		}
		listenOK = append(listenOK, key)
		go func(p int, pc net.PacketConn) {
			buf := make([]byte, 512)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if strings.HasPrefix(string(buf[:n]), "NETPROBE?") {
					ip, _, _ := net.SplitHostPort(addr.String())
					addInbound(fmt.Sprintf("udp/%d", p), ip)
					pc.WriteTo([]byte(fmt.Sprintf("NETPROBE-OK %s %d", host, p)), addr)
				}
			}
		}(p, pc)
	}
}

var gif1x1 = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

// handleTCP records who connected; browsers get a small page or image,
// everything else a one-line banner.
func handleTCP(c net.Conn, p int) {
	defer c.Close()
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	addInbound(fmt.Sprintf("tcp/%d", p), ip)
	c.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	br := bufio.NewReader(c)
	first, _ := br.ReadString('\n')
	c.SetDeadline(time.Now().Add(5 * time.Second))
	f := strings.Fields(first)
	if len(f) >= 2 && (f[0] == "GET" || f[0] == "HEAD") {
		for { // skip headers
			h, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(h) == "" {
				break
			}
		}
		if strings.Contains(f[1], "p.gif") {
			fmt.Fprintf(c, "HTTP/1.0 200 OK\r\nContent-Type: image/gif\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nContent-Length: %d\r\n\r\n", len(gif1x1))
			c.Write(gif1x1)
			return
		}
		body := fmt.Sprintf("<!doctype html><meta charset=utf-8><title>NetProbe OK</title><body style=\"font:20px sans-serif;padding:2em\"><h1 style=\"color:green\">OK</h1><p>Reached computer <b>%s</b> on port <b>%d</b> from %s.</p><p>This port works between the two computers.</p>", host, p, ip)
		fmt.Fprintf(c, "HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		return
	}
	fmt.Fprintf(c, "NETPROBE-OK %s %d\r\n", host, p)
	io.Copy(io.Discard, io.LimitReader(br, 4096))
}

/* ---------- probes toward the other computer ---------- */

func classify(err error) result {
	var ne net.Error
	s := err.Error()
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return result{"TIMEOUT", "no answer (dropped by a firewall, or computer off)"}
	case strings.Contains(s, "refused"):
		return result{"REFUSED", "computer answered: port closed or firewall rejects"}
	case strings.Contains(s, "unreachable"):
		return result{"UNREACH", s}
	}
	return result{"ERROR", s}
}

func probeTCP(peer string, p int) result {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(peer, fmt.Sprint(p)), 3*time.Second)
	if err != nil {
		return classify(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "NETPROBE-OK") {
		return result{"OURS", line}
	}
	if line != "" {
		if strings.HasPrefix(line, "220") && strings.Contains(line, "LAN File Server") {
			return result{"SERVICE", "LanFileServer FTP: " + trim(line, 70)}
		}
		return result{"SERVICE", "banner: " + trim(line, 70)}
	}
	// silent service: try HTTP
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET /login HTTP/1.0\r\nHost: %s\r\n\r\n", peer)
	first, _ := br.ReadString('\n')
	first = strings.TrimSpace(first)
	if first == "" {
		return result{"SERVICE", "port open, service did not answer"}
	}
	d := "HTTP: " + trim(first, 40)
	for {
		h, err := br.ReadString('\n')
		h = strings.TrimSpace(h)
		if err != nil || h == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "x-lfs-version:") || strings.HasPrefix(strings.ToLower(h), "server:") {
			d += " | " + trim(h, 50)
		}
	}
	return result{"SERVICE", d}
}

func probeUDP(peer string, p int) result {
	c, err := net.Dial("udp4", net.JoinHostPort(peer, fmt.Sprint(p)))
	if err != nil {
		return classify(err)
	}
	defer c.Close()
	buf := make([]byte, 512)
	for i := 0; i < 2; i++ {
		c.Write([]byte("NETPROBE? " + host))
		c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		n, err := c.Read(buf)
		if err == nil && strings.HasPrefix(string(buf[:n]), "NETPROBE-OK") {
			return result{"OURS", string(buf[:n])}
		}
		if err != nil && !isTimeout(err) {
			return classify(err) // ICMP port unreachable -> refused
		}
	}
	return result{"TIMEOUT", "no UDP answer"}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func probeAll(peer string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 40)
	run := func(key string, f func() result) {
		mu.Lock()
		done := best[key].state == "OURS"
		mu.Unlock()
		if done {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			r := f()
			<-sem
			mu.Lock()
			if old, ok := best[key]; !ok || rank(r.state) > rank(old.state) {
				best[key] = r
			}
			mu.Unlock()
		}()
	}
	for _, p := range tcpPorts {
		p := p
		run(fmt.Sprintf("tcp/%d", p), func() result { return probeTCP(peer, p) })
	}
	for _, p := range udpPorts {
		p := p
		run(fmt.Sprintf("udp/%d", p), func() result { return probeUDP(peer, p) })
	}
	wg.Wait()
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

/* ---------- system information (read only) ---------- */

func sh(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	s := strings.TrimRight(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	if err != nil && s == "" {
		s = "(" + err.Error() + ")"
	}
	return s
}

func cmdU(timeout time.Duration, c string) string { // cmd with UTF-8 output
	return sh(timeout, "cmd", "/c", "chcp 65001 >nul & "+c)
}

func ps(timeout time.Duration, c string) string {
	return sh(timeout, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
		"[Console]::OutputEncoding=[Text.Encoding]::UTF8; "+c)
}

func collectSystem(peer string) string {
	type item struct{ title, out string }
	var items []item
	add := func(t, o string) { items = append(items, item{t, o}) }
	if runtime.GOOS != "windows" {
		add("ping", sh(15*time.Second, "ping", "-c", "3", peer))
		add("ifconfig", sh(10*time.Second, "ifconfig"))
		add("netstat -rn", sh(10*time.Second, "netstat", "-rn", "-f", "inet"))
	} else {
		t := 25 * time.Second
		add("ping "+peer, cmdU(t, "ping -n 4 -w 1000 "+peer))
		add("ping (large packet, 1400 bytes)", cmdU(t, "ping -n 2 -w 1000 -l 1400 "+peer))
		add("tracert "+peer, cmdU(60*time.Second, "tracert -d -h 8 -w 800 "+peer))
		add("arp -a (is the other PC's MAC known = same network segment)", cmdU(t, "arp -a"))
		add("nbtstat -A "+peer+" (NetBIOS name)", cmdU(t, "nbtstat -A "+peer))
		add("net view \\\\"+peer+" (Windows file sharing / SMB)", cmdU(t, "net view \\\\"+peer))
		add("Admin rights? (net session)", cmdU(t, "net session >nul 2>&1 && echo YES, running as administrator || echo NO, normal user"))
		add("Network profile (Public/Private/Domain)", ps(t, "Get-NetConnectionProfile | Format-List Name,InterfaceAlias,NetworkCategory,IPv4Connectivity"))
		add("Windows Firewall profiles", cmdU(t, "netsh advfirewall show allprofiles"))
		add("Firewall policy (GPO) - AllowLocalFirewallRules False = local rules ignored", ps(t, "Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name,Enabled,DefaultInboundAction,AllowLocalFirewallRules,NotifyOnListen -AutoSize | Out-String -Width 200"))
		add("Firewall rules for LanFileServer / NetProbe", ps(60*time.Second, "Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'LAN File|LanFileServer|NetProbe' } | Format-Table DisplayName,Enabled,Direction,Action,Profile -AutoSize | Out-String -Width 200; Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -match 'LanFileServer|NetProbe' } | ForEach-Object { $r = $_ | Get-NetFirewallRule; '{0} | {1} | {2} | {3} | {4}' -f $r.DisplayName,$r.Enabled,$r.Action,$r.Profile,$_.Program }"))
		add("Enabled inbound BLOCK rules", ps(60*time.Second, "Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue | Format-Table DisplayName,Profile -AutoSize | Out-String -Width 200"))
		add("Enabled inbound ALLOW rules with ports (built-in)", ps(90*time.Second, "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | ForEach-Object { $p = $_ | Get-NetFirewallPortFilter; $a = $_ | Get-NetFirewallApplicationFilter; if ($p.LocalPort -ne 'Any') { '{0} | {1} {2} | {3} | {4}' -f $_.DisplayName,$p.Protocol,($p.LocalPort -join ','),$_.Profile,$a.Program } } | Sort-Object -Unique"))
		add("Antivirus / third-party firewall", ps(t, "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object -ExpandProperty displayName; 'Firewall products:'; Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | Select-Object -ExpandProperty displayName"))
		add("Proxy (WinHTTP)", cmdU(t, "netsh winhttp show proxy"))
		add("Proxy (browser / Internet Options)", cmdU(t, `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" | findstr /i "ProxyEnable ProxyServer ProxyOverride AutoConfigURL AutoDetect"`))
		add("IE 'Use Passive FTP'", cmdU(t, `reg query "HKCU\Software\Microsoft\FTP" & reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v "Passive FTP"`))
		add("WebClient (WebDAV) service", cmdU(t, "sc query WebClient"))
		add("Listening TCP ports with program", ps(t, "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique | ForEach-Object { '{0,6}  {1,-15} {2}' -f $_.LocalPort,$_.LocalAddress,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }"))
		add("ipconfig /all", cmdU(t, "ipconfig /all"))
		add("route print -4", cmdU(t, "route print -4"))
		add("Wi-Fi", cmdU(t, "netsh wlan show interfaces"))
		add("OS", ps(t, "(Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,OSArchitecture | Format-List | Out-String).Trim(); 'Domain: ' + (Get-CimInstance Win32_ComputerSystem).Domain"))
	}
	var b strings.Builder
	for _, it := range items {
		fmt.Fprintf(&b, "\n----- %s -----\n%s\n", it.title, it.out)
	}
	return b.String()
}

/* ---------- report ---------- */

func writeReport(peer string, ips []string, info string) string {
	var b strings.Builder
	now := time.Now()
	fmt.Fprintf(&b, "NetProbe v%s report  %s\n", version, now.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "This computer: %s %v\nOther computer: %s\n", host, ips, peer)
	fmt.Fprintf(&b, "Temporary firewall rule for NetProbe on this computer: %v\n\n", tempRule)

	mu.Lock()
	keys := make([]string, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return portKey(keys[i]) < portKey(keys[j]) })
	group := map[string][]string{}
	for _, k := range keys {
		group[best[k].state] = append(group[best[k].state], k)
	}
	var inPeer, inOther []string
	inKeys := make([]string, 0, len(inbound))
	for k := range inbound {
		inKeys = append(inKeys, k)
	}
	sort.Slice(inKeys, func(i, j int) bool { return portKey(inKeys[i]) < portKey(inKeys[j]) })
	for _, k := range inKeys {
		for ip := range inbound[k] {
			t := inbound[k][ip].Format("15:04:05")
			if ip == peer {
				inPeer = append(inPeer, k+"@"+t)
			} else if !net.ParseIP(ip).IsLoopback() {
				inOther = append(inOther, k+" from "+ip+"@"+t)
			}
		}
	}
	mu.Unlock()

	b.WriteString("================ SUMMARY ================\n")
	fmt.Fprintf(&b, "OTHER -> THIS, the other PC reached us on (%d): %s\n", len(inPeer), strings.Join(inPeer, " "))
	if len(inOther) > 0 {
		fmt.Fprintf(&b, "Other computers that reached us: %s\n", strings.Join(inOther, ", "))
	}
	fmt.Fprintf(&b, "THIS -> OTHER, reached NetProbe on the other PC (%d): %s\n", len(group["OURS"]), strings.Join(group["OURS"], " "))
	fmt.Fprintf(&b, "THIS -> OTHER, reached another program on the other PC (%d): %s\n", len(group["SERVICE"]), strings.Join(group["SERVICE"], " "))
	fmt.Fprintf(&b, "THIS -> OTHER, refused (%d): %s\n", len(group["REFUSED"]), strings.Join(group["REFUSED"], " "))
	fmt.Fprintf(&b, "THIS -> OTHER, no answer/timeout (%d): %s\n", len(group["TIMEOUT"]), strings.Join(group["TIMEOUT"], " "))
	if len(group["UNREACH"])+len(group["ERROR"]) > 0 {
		fmt.Fprintf(&b, "THIS -> OTHER, unreachable/error: %s %s\n", strings.Join(group["UNREACH"], " "), strings.Join(group["ERROR"], " "))
	}
	b.WriteString("\nHints:\n")
	switch {
	case len(group["OURS"]) == 0 && len(group["SERVICE"]) == 0 && len(group["REFUSED"]) == 0:
		b.WriteString(" - THIS -> OTHER: nothing answered: the other PC is off, its firewall drops everything,\n   or the two PCs are on separated networks (VLAN / Wi-Fi client isolation). Check ping and arp below.\n")
	case len(group["SERVICE"]) == 0 && len(group["OURS"]) == 0 && len(group["REFUSED"]) > 0:
		b.WriteString(" - THIS -> OTHER: the other PC answers but rejects every port (normal for a PC without shared services).\n")
	}
	if len(inPeer) == 0 {
		b.WriteString(" - The other PC did not reach THIS PC on any port (was NetTest.bat / NetTest.html run there while this was open?).\n")
	}
	if len(listenBusy) > 0 {
		fmt.Fprintf(&b, " - Ports busy on this PC (another program uses them, not tested inbound): %s\n", strings.Join(listenBusy, " "))
	}

	b.WriteString("\n================ DETAILS (THIS -> OTHER) ================\n")
	for _, k := range keys {
		r := best[k]
		fmt.Fprintf(&b, "%-10s %-8s %s\n", k, r.state, r.detail)
	}
	b.WriteString("\n================ SYSTEM ================\n")
	b.WriteString(info)

	if reportName == "" {
		reportName = fmt.Sprintf("NetProbe-%s-%s.txt", host, now.Format("20060102-150405"))
	}
	name := reportName
	text := strings.ReplaceAll(b.String(), "\n", "\r\n")
	dirs := []string{}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if h, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(h, "Desktop"), h)
	}
	dirs = append(dirs, os.TempDir())
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if os.WriteFile(p, append([]byte{0xEF, 0xBB, 0xBF}, text...), 0o644) == nil {
			return p
		}
	}
	fmt.Print(text)
	return "(could not save; report printed above)"
}

var reportName string

func portKey(k string) int {
	var p int
	var proto string
	fmt.Sscanf(strings.Replace(k, "/", " ", 1), "%s %d", &proto, &p)
	if proto == "udp" {
		p += 100000
	}
	return p
}
