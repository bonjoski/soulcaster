//go:build windows

package wrapper

import "os/exec"

func setKillGroupCancel(_ *exec.Cmd) {}
