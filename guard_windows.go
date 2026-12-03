//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

const statusControlCExit = 0xC000013A // the user pressed Ctrl+C / Ctrl+Break

// runGuarded starts the real server as a child process in this same window
// and waits for it. It returns false when this process should be the server
// itself (it already is the child, or the child could not be started).
func runGuarded() bool {
	if childMode || os.Getenv("LFS_NO_GUARD") == "1" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.Stdin, cmd.Stdout = os.Stdin, os.Stdout
	tail := &tailBuf{max: 32 << 10}
	cmd.Stderr = io.MultiWriter(os.Stderr, tail)
	signal.Ignore(os.Interrupt) // Ctrl+C reaches the child too; it decides
	if err := cmd.Start(); err != nil {
		return false // run in this process instead
	}
	cmd.Wait()
	code := cmd.ProcessState.ExitCode()
	switch uint32(code) {
	case 0, statusControlCExit:
		os.Exit(0)
	case exitHandled: // the child already explained why it stops
		fmt.Println("\nPress Enter to exit...")
		fmt.Scanln()
		os.Exit(1)
	}
	last := strings.TrimSpace(tail.String())
	appendCrash(fmt.Sprintf("the server process ended unexpectedly (exit code %d / 0x%X). Last output:\n%s", code, uint32(code), last))
	fmt.Printf("\n !! The server stopped unexpectedly (exit code %d).\n", code)
	fmt.Println("    The details were saved in:", crashLogPath())
	fmt.Println("    Please send that file to support.")
	fmt.Println("\nPress Enter to exit...")
	fmt.Scanln()
	os.Exit(code)
	return true
}

// tailBuf keeps the last max bytes written to it.
type tailBuf struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuf) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

// prepConsole turns off QuickEdit mode: on Windows 10 a single click in the
// console window otherwise "selects" text and freezes every log write, so
// the whole server stops answering until a key is pressed.
func prepConsole() {
	h := windows.Handle(os.Stdin.Fd())
	var m uint32
	if windows.GetConsoleMode(h, &m) == nil {
		const quickEdit, extended = 0x0040, 0x0080
		windows.SetConsoleMode(h, (m&^quickEdit)|extended)
	}
}

func osVersion() string {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("Windows %d.%d build %d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}
