// Package config loads and merges sealrun configuration files.
//
// Two files are consulted: the project file (.sealrun.toml in the working
// directory, committed to git) and the global fallback
// (~/.config/sealrun/config.toml). Secrets defined in the project file win;
// the global file only contributes names the project file does not define.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	// MinMaskableLen is the shortest value that can be masked safely.
	// Shorter values must set mask = false explicitly.
	MinMaskableLen = 8
)

// Backend names accepted in the "backend" field of a secret.
const (
	BackendAWSSM  = "awssm"
	BackendSSM    = "ssm"
	BackendDotenv = "dotenv"
)

// ErrNotFound is returned when neither configuration file exists.
var ErrNotFound = errors.New("no configuration file found")

var (
	nameRe = regexp.MustCompile(`^[a-z0-9_-]+(/[a-z0-9_-]+)*$`)
	envRe  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// Config is the merged, validated configuration.
type Config struct {
	Backends Backends
	secrets  map[string]Secret
}

// Backends holds per-backend connection settings. A nil entry means the
// backend uses its defaults.
type Backends struct {
	AWSSM  *AWSSM
	SSM    *SSM
	Dotenv *Dotenv
}

// AWSSM configures the AWS Secrets Manager backend.
type AWSSM struct {
	Region  string `toml:"region"`
	Profile string `toml:"profile"`
}

// SSM configures the AWS SSM Parameter Store backend.
type SSM struct {
	Region string `toml:"region"`
}

// Dotenv configures the dotenv file backend.
type Dotenv struct {
	Path string `toml:"path"`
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
	// Source is "project" or "global".
	Source string
}

// MaskEnabled reports whether output masking applies. Unspecified means yes.
func (s Secret) MaskEnabled() bool { return s.Mask == nil || *s.Mask }

// MaskSpecified reports whether the file set mask explicitly.
func (s Secret) MaskSpecified() bool { return s.Mask != nil }

// Get returns the secret with the given logical name.
func (c *Config) Get(name string) (Secret, bool) {
	s, ok := c.secrets[name]
	return s, ok
}

// Secrets returns all secrets sorted by logical name.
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

	cfg := &Config{secrets: map[string]Secret{}}
	if projOK {
		cfg.Backends = proj.backends()
		for k, v := range proj.secrets {
			cfg.secrets[k] = v
		}
	}
	if globOK {
		gb := glob.backends()
		if cfg.Backends.AWSSM == nil {
			cfg.Backends.AWSSM = gb.AWSSM
		}
		if cfg.Backends.SSM == nil {
			cfg.Backends.SSM = gb.SSM
		}
		if cfg.Backends.Dotenv == nil {
			cfg.Backends.Dotenv = gb.Dotenv
		}
		for k, v := range glob.secrets {
			if _, exists := cfg.secrets[k]; !exists {
				cfg.secrets[k] = v
			}
		}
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
	Version int `toml:"version"`
	Backend struct {
		AWSSM  *AWSSM  `toml:"awssm"`
		SSM    *SSM    `toml:"ssm"`
		Dotenv *Dotenv `toml:"dotenv"`
	} `toml:"backend"`
	Secrets map[string]rawSecret `toml:"secrets"`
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
	f       file
	secrets map[string]Secret
}

func (p *parsed) backends() Backends {
	return Backends{AWSSM: p.f.Backend.AWSSM, SSM: p.f.Backend.SSM, Dotenv: p.f.Backend.Dotenv}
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
	p := &parsed{secrets: map[string]Secret{}}
	if err := toml.Unmarshal(data, &p.f); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	if p.f.Version != Version {
		return nil, false, fmt.Errorf("%s: unsupported version %d (want %d)", path, p.f.Version, Version)
	}
	if p.f.Backend.Dotenv != nil && p.f.Backend.Dotenv.Path == "" {
		p.f.Backend.Dotenv.Path = DefaultDotenvPath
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
	switch raw.Backend {
	case BackendAWSSM, BackendSSM:
	case BackendDotenv:
		if raw.Field != "" {
			return Secret{}, errors.New("field is not supported by the dotenv backend")
		}
	case "":
		return Secret{}, errors.New("backend is required")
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
