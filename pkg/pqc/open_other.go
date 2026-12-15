//go:build !unix

package pqc

import "os"

func openRegularNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
