package main

// Startup crashes must never just flash the window shut (seen on Windows 10):
//   - Every "cannot start" error goes through pauseExit, so the message stays
//     on screen until Enter is pressed.
//   - On Windows the program runs itself once more as a guarded child (see
//     guard_windows.go). If the child dies for any reason (panic, runtime
//     error, killed by something) the parent keeps the window open, shows
//     the last error lines and writes them to LanFileServer-crash.log.
//   - Long-running background parts recover from a panic and keep going
//     instead of taking the whole server down.

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

const (
	childEnv    = "LFS_GUARDED_CHILD" // set by the guard for the real server process
	exitHandled = 3                   // child already printed why it stops; the guard only waits for Enter
)

var childMode = os.Getenv(childEnv) == "1"

// pauseExit ends the program after a message the user must be able to read.
func pauseExit(code int) {
	if childMode {
		os.Exit(exitHandled) // the guard (same window) waits for Enter
	}
	fmt.Println("\nPress Enter to exit...")
	fmt.Scanln()
	os.Exit(code)
}

// fatalf replaces log.Fatal: show the reason, keep it in the crash log, wait.
func fatalf(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Println("\n !!", msg)
	appendCrash("cannot start: " + msg)
	pauseExit(1)
}

var crashMu sync.Mutex

// crashLogPath: next to the exe when that folder is writable, else in the
// user's own AppData folder (never needs admin rights).
func crashLogPath() string {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	if exe == "" || !writable(dir) {
		if d, err := os.UserConfigDir(); err == nil {
			dir = filepath.Join(d, "LanFileServer")
			os.MkdirAll(dir, 0o700)
		}
	}
	return filepath.Join(dir, "LanFileServer-crash.log")
}

// appendCrash adds one dated entry to the crash log (kept below ~1 MB).
func appendCrash(text string) {
	crashMu.Lock()
	defer crashMu.Unlock()
	p := crashLogPath()
	if st, err := os.Stat(p); err == nil && st.Size() > 1<<20 {
		os.Rename(p, p+".old")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "==== %s  v%s  %s/%s  %s\n%s\n\n", time.Now().Format("2006-01-02 15:04:05"), version, runtime.GOOS, runtime.GOARCH, osVersion(), text)
}

// recoverMain is deferred first thing in main: a panic on the main goroutine
// is shown and logged instead of closing the window.
func recoverMain() {
	if e := recover(); e != nil {
		msg := fmt.Sprintf("panic: %v\n%s", e, debug.Stack())
		fmt.Println("\n !! The program stopped because of an internal error:\n", msg)
		appendCrash(msg)
		fmt.Println(" (saved in", crashLogPath()+")")
		pauseExit(2)
	}
}

// keepRunning runs f; if it panics it is logged and started again after a
// short pause. It returns when f returns normally.
func keepRunning(name string, f func()) {
	for {
		if !runRecovered(name, f) {
			return
		}
		time.Sleep(time.Second)
	}
}

func runRecovered(name string, f func()) (panicked bool) {
	defer func() {
		if e := recover(); e != nil {
			panicked = true
			msg := fmt.Sprintf("%s: panic: %v\n%s", name, e, debug.Stack())
			log.Printf("!! %s stopped by an internal error (restarting): %v", name, e)
			appendCrash(msg)
		}
	}()
	f()
	return false
}
