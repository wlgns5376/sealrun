//go:build !unix

package config

import (
	"fmt"
	"io/fs"
	"os"
)

// openNoFollow opens path for reading. Non-Unix targets have no
// O_NOFOLLOW; the lstat in openDotenvFile already rejected non-regular
// files.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}

// trustedRegular rejects non-regular and world-writable files. Ownership
// is checked on Unix only.
func trustedRegular(path string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if fi.Mode()&0o002 != 0 {
		return fmt.Errorf("%s: world-writable", path)
	}
	return nil
}
