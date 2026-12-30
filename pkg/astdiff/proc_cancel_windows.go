//go:build windows

package astdiff

import "os/exec"

func setKillGroupCancel(_ *exec.Cmd) {}
