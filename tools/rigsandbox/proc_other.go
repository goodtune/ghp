//go:build !unix

package main

import (
	"errors"
	"os/exec"
	"time"
)

func detach(*exec.Cmd) error { return errors.New("the rig sandbox runs on Unix only") }

func alive(int) bool { return false }

func stop(int, time.Duration) bool { return false }
