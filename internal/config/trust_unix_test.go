//go:build unix

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDiscoveredFileNotRegular(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		root := tree(t, nil)
		gitDir(t, root)
		outside := filepath.Join(filepath.Dir(root), "outside.env")
		if err := os.WriteFile(outside, []byte("LEAK=testdata-secret-leak\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, ".seal")); err != nil {
			t.Fatal(err)
		}
		_, err := Default().Defaults(root)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v", err)
		}
		if strings.Contains(err.Error(), "testdata-secret") {
			t.Fatalf("error leaks a value: %v", err)
		}
	})

	t.Run("fifo", func(t *testing.T) {
		root := tree(t, nil)
		gitDir(t, root)
		fifo := filepath.Join(root, ".seal")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := Default().Defaults(root)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("err = %v", err)
			}
		case <-time.After(time.Second):
			// A blocking open would wait for a writer. Opening the write
			// end lets the process exit, and the test still fails.
			w, _ := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
			if w != nil {
				_ = w.Close()
			}
			t.Fatal("opening a fifo .seal blocked")
		}
	})

	t.Run("directory", func(t *testing.T) {
		root := tree(t, nil)
		gitDir(t, root)
		if err := os.Mkdir(filepath.Join(root, ".seal"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Default().Defaults(root)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestDiscoveredFilePermissions(t *testing.T) {
	t.Run("world-writable", func(t *testing.T) {
		root := tree(t, map[string]string{
			".seal": "TOKEN=testdata-secret-ww\n",
		})
		gitDir(t, root)
		if err := os.Chmod(filepath.Join(root, ".seal"), 0o666); err != nil {
			t.Fatal(err)
		}
		_, err := Default().Defaults(root)
		if err == nil || !strings.Contains(err.Error(), "world-writable") {
			t.Fatalf("err = %v", err)
		}
		if strings.Contains(err.Error(), "testdata-secret") {
			t.Fatalf("error leaks a value: %v", err)
		}
	})

	t.Run("group-writable is allowed", func(t *testing.T) {
		root := tree(t, map[string]string{
			".seal": "TOKEN=testdata-secret-group\n",
		})
		gitDir(t, root)
		if err := os.Chmod(filepath.Join(root, ".seal"), 0o660); err != nil {
			t.Fatal(err)
		}
		got, err := Default().Defaults(root)
		if err != nil || names(got) != "token=TOKEN" {
			t.Fatalf("Defaults = %s, %v", names(got), err)
		}
	})
}

type fakeInfo struct {
	mode fs.FileMode
	sys  any
}

func (f fakeInfo) Name() string       { return ".seal" }
func (f fakeInfo) Size() int64        { return 1 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return f.sys }

func TestTrustedRegularOwner(t *testing.T) {
	uid := uint32(os.Getuid())
	tests := []struct {
		name string
		info fakeInfo
		want string
	}{
		{"other user", fakeInfo{mode: 0o600, sys: &syscall.Stat_t{Uid: uid + 1}}, "not owned by the current user"},
		{"ours", fakeInfo{mode: 0o600, sys: &syscall.Stat_t{Uid: uid}}, ""},
		{"world-writable", fakeInfo{mode: 0o666, sys: &syscall.Stat_t{Uid: uid}}, "world-writable"},
		{"symlink", fakeInfo{mode: os.ModeSymlink | 0o777, sys: &syscall.Stat_t{Uid: uid}}, "not a regular file"},
		{"unreadable owner", fakeInfo{mode: 0o600, sys: nil}, "not owned by the current user"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := trustedRegular("proj/.seal", tc.info)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
