//go:build !windows

package main

import "runtime"

func runGuarded() bool { return false }

func prepConsole() {}

func osVersion() string { return runtime.GOOS }
