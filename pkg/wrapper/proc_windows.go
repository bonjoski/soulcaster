//go:build windows

package wrapper

import "os/exec"

func configureBoundedProcGroup(_ *exec.Cmd) {}
