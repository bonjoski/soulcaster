//go:build windows

package astdiff

import "os/exec"

func configureBoundedProcGroup(_ *exec.Cmd) {}
