//go:build unix

package config

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openNoFollow opens path without following a symlink and without
// blocking if the final component is a FIFO.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// trustedRegular rejects anything that is not a regular file owned by
// the current user. World-writable means mode&0o002 != 0.
func trustedRegular(path string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s: not owned by the current user", path)
	}
	if fi.Mode()&0o002 != 0 {
		return fmt.Errorf("%s: world-writable", path)
	}
	return nil
}
