package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultServerURL is the default HookTap server base URL. Release builds override it via -ldflags.
var DefaultServerURL = "http://localhost:8080"

var ErrNotLoggedIn = errors.New("not logged in")

// Config stores local HookTap CLI credentials and server preferences at ~/.config/hooktap/config.json.
type Config struct {
	ServerURL    string `json:"server_url"`
	Token        string `json:"token"`
	GitHubHandle string `json:"github_handle"`
}

// Path resolves the config file path, honoring HOOKTAP_CONFIG and XDG_CONFIG_HOME.
func Path() (string, error) {
	if override := strings.TrimSpace(os.Getenv("HOOKTAP_CONFIG")); override != "" {
		return override, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "hooktap", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "hooktap", "config.json"), nil
}

// Load reads the CLI configuration from disk. Returns ErrNotLoggedIn if the file does not exist or lacks a token.
func Load() (*Config, error) {
	p, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotLoggedIn
		}
		return nil, fmt.Errorf("read config %s: %w", p, err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", p, err)
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if cfg.ServerURL == "" {
		cfg.ServerURL = DefaultServerURL
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, ErrNotLoggedIn
	}
	return &cfg, nil
}

// Save atomically writes cfg to disk with 0700 directory and 0600 file permissions.
func Save(cfg *Config) error {
	p, err := Path()
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}

	out := *cfg
	out.ServerURL = strings.TrimRight(strings.TrimSpace(out.ServerURL), "/")
	if out.ServerURL == "" {
		out.ServerURL = DefaultServerURL
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpPath, p); err != nil {
		return fmt.Errorf("rename config file: %w", err)
	}
	cleanup = false
	return nil
}

// Remove deletes the local config file if it exists.
func Remove() error {
	p, err := Path()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove config %s: %w", p, err)
	}
	return nil
}
