package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/wlgns5376/sealrun/internal/backend/dotenv"
)

// Auto-mapped secrets: every key of a dotenv file sealrun is told about
// becomes a secret without a [secrets] entry. A file is known either
// because a backend declares its path, or because its name is listed in
// [backend.dotenv] discover (".seal" when unset) and it sits in the
// project tree. Without a project file there is no tree: only the working
// directory and its parents are looked at, and only up to the trust
// boundary (the nearest git root, otherwise $HOME, otherwise the working
// directory alone when that is outside $HOME).
//
// The name is the lower-cased key, prefixed with the instance name of a
// named backend or with the directory of a discovered file; the
// environment variable is the key itself. An explicit [secrets] entry
// with the same name, or for the same file and key, replaces the
// auto-mapped one.

// SourceAuto is the Source of an auto-mapped secret.
const SourceAuto = "auto"

// discoveredPrefix starts the backend ID of a discovered file
// ("dotenv:apps/api/.secret"). ":" cannot appear in a declared ID.
const discoveredPrefix = BackendDotenv + ":"

var (
	autoKeyRe        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	invalidNameChars = regexp.MustCompile(`[^a-z0-9_-]`)
	// skipDirs are never searched for discovered files; hidden
	// directories are skipped as well.
	skipDirs = []string{"node_modules", "vendor"}
)

// All returns every secret: the explicit ones, the keys of declared
// dotenv files and the keys of every discovered file under the project
// root. It walks the project tree when discover is set.
func (c *Config) All(cwd string) ([]Secret, error) {
	near, err := c.near(cwd)
	if err != nil {
		return nil, err
	}
	far, err := c.walk()
	if err != nil {
		return nil, err
	}
	auto, err := mergeAuto(near, far)
	if err != nil {
		return nil, err
	}
	out := append(c.Secrets(), auto...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Find returns the secret called name. The project tree is walked only
// when name is neither explicit, nor in a declared file, nor in a
// discovered file of cwd or one of its parents.
func (c *Config) Find(name, cwd string) (Secret, bool, error) {
	if s, ok := c.secrets[name]; ok {
		return s, true, nil
	}
	near, err := c.near(cwd)
	if err != nil {
		return Secret{}, false, err
	}
	for _, s := range near {
		if s.Name == name {
			return s, true, nil
		}
	}
	far, err := c.walk()
	if err != nil {
		return Secret{}, false, err
	}
	for _, s := range far {
		if s.Name == name {
			return s, true, nil
		}
	}
	return Secret{}, false, nil
}

// Defaults returns the secrets a run without --only injects: the explicit
// ones, the keys of discovered files in cwd and its parents up to the
// project root (the nearest file wins an environment variable), and the
// keys of declared dotenv files. Discovered files elsewhere in the tree
// are left out; they are reachable by name. No directory is walked.
func (c *Config) Defaults(cwd string) ([]Secret, error) {
	out := c.Secrets()
	byEnv := map[string]Secret{}
	for _, s := range out {
		byEnv[s.Env] = s
	}
	chain, err := c.chain(cwd)
	if err != nil {
		return nil, err
	}
	declared, err := c.declared()
	if err != nil {
		return nil, err
	}
	if _, err := mergeAuto(chain, declared); err != nil {
		return nil, err
	}
	files := map[string]bool{}
	for _, s := range chain {
		files[s.File] = true
		if _, taken := byEnv[s.Env]; !taken {
			byEnv[s.Env] = s
			out = append(out, s)
		}
	}
	for _, s := range declared {
		if files[s.File] {
			continue
		}
		if other, taken := byEnv[s.Env]; taken {
			if other.Source == SourceAuto && !strings.HasPrefix(other.Backend, discoveredPrefix) {
				return nil, fmt.Errorf("env %q is provided by both %q and %q; choose one with --only", s.Env, other.Name, s.Name)
			}
			continue
		}
		byEnv[s.Env] = s
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// near is what can be listed without walking: declared files, then
// discovered files from cwd upwards.
func (c *Config) near(cwd string) ([]Secret, error) {
	declared, err := c.declared()
	if err != nil {
		return nil, err
	}
	chain, err := c.chain(cwd)
	if err != nil {
		return nil, err
	}
	return mergeAuto(declared, chain)
}

// mergeAuto concatenates lists, dropping a file that an earlier list
// already covered and rejecting two files that produce the same name.
func mergeAuto(lists ...[]Secret) ([]Secret, error) {
	var out []Secret
	byName := map[string]string{}
	done := map[string]bool{}
	for _, list := range lists {
		files := map[string]bool{}
		for _, s := range list {
			if done[s.File] {
				continue
			}
			files[s.File] = true
			if other, dup := byName[s.Name]; dup {
				return nil, fmt.Errorf("secret %q is defined by both %s and %s; rename a key or add an explicit [secrets] entry", s.Name, other, s.File)
			}
			byName[s.Name] = s.File
			out = append(out, s)
		}
		for f := range files {
			done[f] = true
		}
	}
	return out, nil
}

// declared returns the auto-mapped keys of every dotenv backend whose
// path was written in a configuration file.
func (c *Config) declared() ([]Secret, error) {
	ids := make([]string, 0, len(c.auto))
	for id := range c.auto {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []Secret
	for _, id := range ids {
		b := c.Backends[id]
		ss, err := c.fileSecrets(b.Path, id, b.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, ss...)
	}
	return out, nil
}

// chain returns the keys of discovered files in cwd and its parents up
// to the project root, nearest directory first.
func (c *Config) chain(cwd string) ([]Secret, error) {
	if len(c.Discover) == 0 {
		return nil, nil
	}
	if c.root == "" {
		return c.above(cwd)
	}
	root, err := filepath.Abs(c.root)
	if err != nil {
		return nil, err
	}
	var out []Secret
	for dir := cwd; ; dir = filepath.Dir(dir) {
		rel, err := filepath.Rel(root, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			break // cwd is outside the root
		}
		for _, name := range c.Discover {
			ss, err := c.discovered(root, filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			out = append(out, ss...)
		}
		if rel == "." {
			break
		}
	}
	return out, nil
}

// above is chain without a project file: parents of cwd are looked at
// until the trust boundary, names carry no directory prefix and the
// nearest file wins a name. Two keys that differ only in case are an
// error, in one file or across the directories that were searched.
func (c *Config) above(cwd string) ([]Secret, error) {
	dir, err := filepath.Abs(cwd)
	if err != nil {
		return nil, err
	}
	dir = filepath.Clean(dir)
	stop, err := trustStop(dir)
	if err != nil {
		return nil, err
	}
	var out []Secret
	seen := map[string]seenAuto{}
	for {
		for _, name := range c.Discover {
			path := filepath.Join(dir, name)
			ss, err := c.fileSecrets(path, discoveredPrefix+filepath.ToSlash(path), "")
			if err != nil {
				return nil, err
			}
			for _, s := range ss {
				if prev, ok := seen[s.Name]; ok {
					if prev.key != s.Key {
						return nil, fmt.Errorf("secret %q is defined by both %s and %s; rename a key or add an explicit [secrets] entry", s.Name, prev.file, s.File)
					}
					continue // same key: the nearer file already won
				}
				seen[s.Name] = seenAuto{key: s.Key, file: s.File}
				out = append(out, s)
			}
		}
		if dir == stop {
			return out, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return out, nil
		}
		dir = parent
	}
}

// seenAuto is the nearest auto-mapped key kept for a lowered name.
type seenAuto struct {
	key  string
	file string
}

// trustStop is the last directory above may search. The nearest directory
// that contains .git wins. Without one, the search stops at the user's
// home when cwd is inside it, and at cwd when it is not.
func trustStop(cwd string) (string, error) {
	dir := cwd
	for {
		if gitRoot(dir) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return cwd, nil
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return cwd, nil
	}
	home = filepath.Clean(home)
	if dirContains(home, cwd) {
		return home, nil
	}
	return cwd, nil
}

// gitRoot reports whether dir contains a .git entry (directory, file or
// symlink). The entry is not followed.
func gitRoot(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

// dirContains reports whether child is parent or a directory inside it.
func dirContains(parent, child string) bool {
	parent = filepath.Clean(parent)
	child = filepath.Clean(child)
	if parent == child {
		return true
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// walk returns the keys of every discovered file under the project root;
// without a project file nothing is walked. The result is kept for later
// calls.
func (c *Config) walk() ([]Secret, error) {
	if len(c.Discover) == 0 || c.root == "" || c.walked != nil {
		return c.walked, nil
	}
	root, err := filepath.Abs(c.root)
	if err != nil {
		return nil, err
	}
	out := []Secret{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir // unreadable directory
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || slices.Contains(skipDirs, name)) {
				return fs.SkipDir
			}
			return nil
		}
		if !slices.Contains(c.Discover, name) {
			return nil
		}
		ss, err := c.discovered(root, path)
		out = append(out, ss...)
		return err
	})
	if err != nil {
		return nil, err
	}
	c.walked = out
	return out, nil
}

// discovered returns the keys of one discovered file. Its secrets are
// prefixed with the file's directory relative to root.
func (c *Config) discovered(root, path string) ([]Secret, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return nil, err
	}
	rel = filepath.ToSlash(rel)
	var segs []string
	for _, s := range strings.Split(rel, "/")[:strings.Count(rel, "/")] {
		segs = append(segs, invalidNameChars.ReplaceAllString(strings.ToLower(s), "_"))
	}
	return c.fileSecrets(path, discoveredPrefix+rel, strings.Join(segs, "/"))
}

// fileSecrets maps the keys of one dotenv file; a missing file has none.
// Keys that cannot be an environment variable name are skipped, and so
// are keys an explicit secret already covers.
func (c *Config) fileSecrets(path, backendID, prefix string) ([]Secret, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := openDotenvFile(abs)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	vars, err := dotenv.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Secret
	for _, k := range keys {
		if !autoKeyRe.MatchString(k) {
			continue
		}
		name := strings.ToLower(k)
		if prefix != "" {
			name = prefix + "/" + name
		}
		if _, explicit := c.secrets[name]; explicit || c.explicitKey(abs, k) {
			continue
		}
		out = append(out, Secret{Name: name, Backend: backendID, Key: k, Env: k, Source: SourceAuto, File: abs})
	}
	return out, nil
}

// openDotenvFile opens path only when it is a regular file owned by the
// current user and not world-writable. A missing file is os.ErrNotExist.
// The open uses O_NOFOLLOW so a symlink swapped in after the lstat is
// not followed, and O_NONBLOCK so a FIFO swapped in cannot block.
func openDotenvFile(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := trustedRegular(path, fi); err != nil {
		return nil, err
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := trustedRegular(path, st); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// explicitKey reports whether an explicit secret reads key from the
// dotenv file at abs.
func (c *Config) explicitKey(abs, key string) bool {
	for _, s := range c.secrets {
		if s.Key != key {
			continue
		}
		b, ok := c.Backends[s.Backend]
		if !ok || b.Kind != BackendDotenv {
			continue
		}
		if p, err := filepath.Abs(b.Path); err == nil && p == abs {
			return true
		}
	}
	return false
}

// discoverNames validates the discover setting: a list of file names.
func discoverNames(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("[backend.dotenv] discover: want a list of file names")
	}
	out := []string{} // an empty list turns discovery off
	for _, e := range list {
		s, ok := e.(string)
		if !ok || s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
			return nil, fmt.Errorf("[backend.dotenv] discover: %v is not a file name", e)
		}
		out = append(out, s)
	}
	return out, nil
}
