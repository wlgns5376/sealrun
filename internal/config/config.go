// Package config loads and merges sealrun configuration files.
//
// Two files are consulted: the project file (the nearest .sealrun.toml in
// the working directory or a parent, committed to git) and the global
// fallback (~/.config/sealrun/config.toml). Secrets and backends defined in
// the project file win; the global file only contributes names the project
// file does not define.
//
// Keys of dotenv files need no [secrets] entry, and files named .seal are
// picked up without any configuration: see auto.go.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	// ProjectFile is the per-project configuration file name.
	ProjectFile = ".sealrun.toml"
	// Version is the only supported schema version.
	Version = 1
	// DefaultDotenvPath is used when [backend.dotenv] has no path.
	DefaultDotenvPath = ".env"
	// DefaultDiscover is the dotenv file name looked for when no file sets
	// [backend.dotenv] discover.
	DefaultDiscover = ".seal"
	// MinMaskableLen is the shortest value that can be masked safely.
	// Shorter values must set mask = false explicitly.
	MinMaskableLen = 8
)

// Backend names accepted in the "backend" field of a secret.
const (
	BackendAWSSM    = "awssm"
	BackendSSM      = "ssm"
	BackendDotenv   = "dotenv"
	BackendKeychain = "keychain"
)

// ErrNotFound is returned when neither configuration file exists.
var ErrNotFound = errors.New("no configuration file found")

var (
	nameRe = regexp.MustCompile(`^[a-z0-9_-]+(/[a-z0-9_-]+)*$`)
	envRe  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// Config is the merged, validated configuration.
type Config struct {
	// Backends maps a backend ID ("awssm", "dotenv.tests/secrets") to its
	// settings: every declared backend plus the default instance of each
	// kind a secret uses without declaring it.
	Backends map[string]Backend
	// Discover lists the dotenv file names looked for in the project tree
	// ([backend.dotenv] discover, DefaultDiscover when unset; an empty list
	// turns discovery off).
	Discover []string
	secrets  map[string]Secret
	// auto holds the IDs of dotenv backends whose path was written in a
	// file; their keys are auto-mapped.
	auto map[string]bool
	// root is the project file's directory, empty without a project file.
	root   string
	walked []Secret
}

// Backend is one backend instance. [backend.<kind>] is the default
// instance (empty Name, ID "<kind>"); [backend.<kind>.<name>] is a named
// instance with ID "<kind>.<name>".
type Backend struct {
	Kind    string
	Name    string
	Region  string // awssm, ssm
	Profile string // awssm
	// Path is the dotenv file; a relative path is joined with the directory
	// of the configuration file that declared the backend.
	Path string
	// Service is the keychain service name; empty means the default.
	Service string
}

// ID is the value a secret's backend field uses to refer to b.
func (b Backend) ID() string {
	if b.Name == "" {
		return b.Kind
	}
	return b.Kind + "." + b.Name
}

// settings lists the keys each backend kind accepts. They cannot be used
// as instance names: [backend.awssm.region] would be ambiguous.
var settings = map[string][]string{
	BackendAWSSM:    {"region", "profile"},
	BackendSSM:      {"region"},
	BackendDotenv:   {"path", "discover"},
	BackendKeychain: {"service"},
}

// Secret is one logical secret mapping.
type Secret struct {
	Name    string
	Backend string
	Key     string
	Field   string
	Env     string
	Approve bool
	// Mask is nil when the file did not specify it.
	Mask *bool
	// Source is "project", "global" or SourceAuto.
	Source string
	// File is the dotenv file an auto-mapped secret is read from; empty
	// for an explicit secret.
	File string
}

// MaskEnabled reports whether output masking applies. Unspecified means yes.
func (s Secret) MaskEnabled() bool { return s.Mask == nil || *s.Mask }

// MaskSpecified reports whether the file set mask explicitly.
func (s Secret) MaskSpecified() bool { return s.Mask != nil }

// Get returns the explicit secret with the given logical name.
func (c *Config) Get(name string) (Secret, bool) {
	s, ok := c.secrets[name]
	return s, ok
}

// Secrets returns the explicit secrets sorted by logical name.
func (c *Config) Secrets() []Secret {
	out := make([]Secret, 0, len(c.secrets))
	for _, s := range c.secrets {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// EnvName derives the default environment variable name from a logical
// name: upper-cased, with "/" and "-" replaced by "_".
func EnvName(name string) string {
	r := strings.NewReplacer("/", "_", "-", "_")
	return strings.ToUpper(r.Replace(name))
}

// DefaultGlobalPath returns $XDG_CONFIG_HOME/sealrun/config.toml, falling
// back to ~/.config/sealrun/config.toml.
func DefaultGlobalPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "sealrun", "config.toml")
}

// Default is the configuration used when no file exists: no secrets, no
// backends, only files named DefaultDiscover from the working directory
// up to the trust boundary (see above).
func Default() *Config {
	return &Config{Backends: map[string]Backend{}, secrets: map[string]Secret{}, auto: map[string]bool{}, Discover: []string{DefaultDiscover}}
}

// Load reads and merges the project and global files. Either path may be
// empty or point to a missing file; ErrNotFound is returned only when both
// are absent.
func Load(projectPath, globalPath string) (*Config, error) {
	proj, projOK, err := loadFile(projectPath, "project")
	if err != nil {
		return nil, err
	}
	glob, globOK, err := loadFile(globalPath, "global")
	if err != nil {
		return nil, err
	}
	if !projOK && !globOK {
		return nil, ErrNotFound
	}

	cfg := Default()
	cfg.Discover = nil
	// root stays empty without a project file, including when only the
	// global file exists. Discovery then uses above's trust boundary
	// instead of walking to the filesystem root.
	if proj != nil {
		cfg.root = proj.dir
	}
	dirs := map[string]string{}
	for _, p := range []*parsed{proj, glob} {
		if p == nil {
			continue
		}
		dirs[p.source] = p.dir
		for id, b := range p.backends {
			if _, exists := cfg.Backends[id]; !exists {
				cfg.Backends[id] = b
				if p.auto[id] {
					cfg.auto[id] = true
				}
			}
		}
		if cfg.Discover == nil {
			cfg.Discover = p.discover
		}
		for k, v := range p.secrets {
			if _, exists := cfg.secrets[k]; !exists {
				cfg.secrets[k] = v
			}
		}
	}

	if cfg.Discover == nil {
		cfg.Discover = []string{DefaultDiscover}
	}

	for _, s := range cfg.Secrets() {
		if _, ok := cfg.Backends[s.Backend]; ok {
			continue
		}
		kind, name, named := strings.Cut(s.Backend, ".")
		if named {
			return nil, fmt.Errorf("secret %q: backend %q is not defined (add [backend.%s.%q])", s.Name, s.Backend, kind, name)
		}
		b, err := newBackend(kind, "", nil, dirs[s.Source])
		if err != nil {
			return nil, err
		}
		cfg.Backends[s.Backend] = b
	}

	byEnv := map[string]string{}
	for _, s := range cfg.Secrets() {
		if other, dup := byEnv[s.Env]; dup {
			return nil, fmt.Errorf("env %q is used by both %q and %q", s.Env, other, s.Name)
		}
		byEnv[s.Env] = s.Name
	}
	return cfg, nil
}

// file mirrors the TOML layout.
type file struct {
	Version int                       `toml:"version"`
	Backend map[string]map[string]any `toml:"backend"`
	Secrets map[string]rawSecret      `toml:"secrets"`
}

type rawSecret struct {
	Backend string `toml:"backend"`
	Key     string `toml:"key"`
	Field   string `toml:"field"`
	Env     string `toml:"env"`
	Approve bool   `toml:"approve"`
	Mask    *bool  `toml:"mask"`
}

type parsed struct {
	f        file
	source   string
	dir      string
	backends map[string]Backend
	secrets  map[string]Secret
	// auto and discover: see Config.
	auto     map[string]bool
	discover []string
}

// parseBackends turns the [backend] tables of one file into instances.
// Inside [backend.<kind>], string keys configure the default instance and
// sub-tables are named instances. Unknown kinds are ignored.
func parseBackends(raw map[string]map[string]any, dir string) (map[string]Backend, error) {
	out := map[string]Backend{}
	for kind, table := range raw {
		keys, known := settings[kind]
		if !known {
			continue
		}
		def := map[string]any{}
		for k, v := range table {
			sub, isTable := v.(map[string]any)
			if !isTable {
				def[k] = v
				continue
			}
			if slices.Contains(keys, k) {
				return nil, fmt.Errorf("[backend.%s.%s]: %q is a setting of [backend.%s], not a backend name", kind, k, k, kind)
			}
			if !nameRe.MatchString(k) {
				return nil, fmt.Errorf("[backend.%s.%q]: invalid backend name (want %s)", kind, k, nameRe)
			}
			b, err := newBackend(kind, k, sub, dir)
			if err != nil {
				return nil, err
			}
			out[b.ID()] = b
		}
		if len(def) > 0 || len(table) == 0 {
			b, err := newBackend(kind, "", def, dir)
			if err != nil {
				return nil, err
			}
			out[kind] = b
		}
	}
	return out, nil
}

// newBackend builds one instance from its table; t may be nil for an
// undeclared default instance.
func newBackend(kind, name string, t map[string]any, dir string) (Backend, error) {
	b := Backend{Kind: kind, Name: name}
	str := func(key string) (string, error) {
		v, ok := t[key]
		if !ok {
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("[backend.%s] %s: want a string", b.ID(), key)
		}
		return s, nil
	}
	var err error
	switch kind {
	case BackendAWSSM:
		if b.Region, err = str("region"); err == nil {
			b.Profile, err = str("profile")
		}
	case BackendSSM:
		b.Region, err = str("region")
	case BackendKeychain:
		b.Service, err = str("service")
	case BackendDotenv:
		if b.Path, err = str("path"); err != nil {
			break
		}
		if b.Path == "" {
			if name != "" {
				return b, fmt.Errorf("[backend.%s]: path is required", b.ID())
			}
			b.Path = DefaultDotenvPath
		}
		if !filepath.IsAbs(b.Path) {
			b.Path = filepath.Join(dir, b.Path)
		}
	}
	return b, err
}

// FindProject returns the nearest ProjectFile in dir or one of its
// parents, or ProjectFile (relative to the working directory) when there
// is none.
func FindProject(dir string) string {
	for {
		p := filepath.Join(dir, ProjectFile)
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ProjectFile
		}
		dir = parent
	}
}

func loadFile(path, source string) (*parsed, bool, error) {
	if path == "" {
		return nil, false, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	p := &parsed{source: source, dir: filepath.Dir(path), secrets: map[string]Secret{}, auto: map[string]bool{}}
	if err := toml.Unmarshal(data, &p.f); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	if p.f.Version != Version {
		return nil, false, fmt.Errorf("%s: unsupported version %d (want %d)", path, p.f.Version, Version)
	}
	if p.backends, err = parseBackends(p.f.Backend, p.dir); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	for k, v := range p.f.Backend[BackendDotenv] {
		sub, named := v.(map[string]any)
		switch {
		case named:
			if _, ok := sub["discover"]; ok {
				return nil, false, fmt.Errorf("%s: [backend.dotenv.%s]: discover belongs in [backend.dotenv]", path, k)
			}
			p.auto[BackendDotenv+"."+k] = true
		case k == "path":
			p.auto[BackendDotenv] = true
		case k == "discover":
			if p.discover, err = discoverNames(v); err != nil {
				return nil, false, fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	for name, raw := range p.f.Secrets {
		s, err := validate(name, raw, source)
		if err != nil {
			return nil, false, fmt.Errorf("%s: secret %q: %w", path, name, err)
		}
		p.secrets[name] = s
	}
	return p, true, nil
}

func validate(name string, raw rawSecret, source string) (Secret, error) {
	if !nameRe.MatchString(name) {
		return Secret{}, fmt.Errorf("invalid name (want %s)", nameRe)
	}
	if raw.Backend == "" {
		return Secret{}, errors.New("backend is required")
	}
	kind, _, _ := strings.Cut(raw.Backend, ".")
	switch kind {
	case BackendAWSSM, BackendSSM:
	case BackendDotenv, BackendKeychain:
		if raw.Field != "" {
			return Secret{}, fmt.Errorf("field is not supported by the %s backend", kind)
		}
	default:
		return Secret{}, fmt.Errorf("unknown backend %q", raw.Backend)
	}
	if raw.Key == "" {
		return Secret{}, errors.New("key is required")
	}
	env := raw.Env
	if env == "" {
		env = EnvName(name)
	}
	if !envRe.MatchString(env) {
		return Secret{}, fmt.Errorf("invalid env name %q", env)
	}
	return Secret{
		Name:    name,
		Backend: raw.Backend,
		Key:     raw.Key,
		Field:   raw.Field,
		Env:     env,
		Approve: raw.Approve,
		Mask:    raw.Mask,
		Source:  source,
	}, nil
}
