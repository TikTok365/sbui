package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Config stores persistent settings for sb-panel.
type Config struct {
	Bind          string `json:"bind"`
	Port          int    `json:"port"`
	BasePath      string `json:"base_path"`
	Username      string `json:"username"`
	PasswordHash  string `json:"password_hash"`
	SessionSecret string `json:"session_secret"`
	CoreType      string `json:"core_type"` // "sing-box" (default)
	CoreBin       string `json:"core_bin"`
	CoreConfig    string `json:"core_config"`
	ConfDir       string `json:"conf_dir"`
	LogFile       string `json:"log_file"`
	TLSCert       string `json:"tls_cert"`
	TLSKey        string `json:"tls_key"`
	MockMode              bool   `json:"mock_mode"` // Skip executing sing-box check / systemctl when testing
	PublicHost            string `json:"public_host,omitempty"`
	SessionTTLSec         int    `json:"session_ttl_sec,omitempty"`
	TrafficFile           string `json:"traffic_file,omitempty"`
	TrafficIntervalSec    int    `json:"traffic_interval_sec,omitempty"`
	ClashAPIURL           string `json:"clash_api_url,omitempty"`
	ClashAPISecret        string `json:"clash_api_secret,omitempty"`
}

// DefaultConfig returns a secure default configuration.
func DefaultConfig() *Config {
	return &Config{
		Bind:          "127.0.0.1",
		Port:          randomPort(),
		BasePath:      "/" + randomHex(6) + "/",
		Username:      "admin",
		SessionSecret: randomHex(32),
		CoreType:      "sing-box",
		CoreBin:       "/etc/sing-box/bin/sing-box",
		CoreConfig:    "/etc/sing-box/config.json",
		ConfDir:       "/etc/sing-box/conf",
		LogFile:       "/var/log/sing-box/access.log",
		TLSCert:            "/etc/sing-box/tls/self.crt",
		TLSKey:             "/etc/sing-box/tls/self.key",
		SessionTTLSec:      86400 * 7,
		TrafficFile:        "/etc/sing-box/panel/traffic.json",
		TrafficIntervalSec: 30,
	}
}

// NormalizeBasePath ensures BasePath starts and ends with "/".
func NormalizeBasePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p = p + "/"
	}
	return p
}

// Load reads config from disk.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Bind == "" {
		cfg.Bind = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", cfg.Port)
	}
	cfg.BasePath = NormalizeBasePath(cfg.BasePath)
	if cfg.Username == "" {
		cfg.Username = "admin"
	}
	if cfg.CoreType == "" {
		cfg.CoreType = "sing-box"
	}
	if cfg.SessionTTLSec <= 0 {
		cfg.SessionTTLSec = 86400 * 7
	}
	if cfg.SessionSecret == "" {
		cfg.SessionSecret = randomHex(32)
	}
	if cfg.TrafficIntervalSec <= 0 {
		cfg.TrafficIntervalSec = 30
	}
	return &cfg, nil
}

// Save writes config atomically with mode 0600.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	cfg.BasePath = NormalizeBasePath(cfg.BasePath)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SetPassword hashes and sets the administrator password.
func (c *Config) SetPassword(plain string) error {
	if len(plain) < 6 {
		return errors.New("password must be at least 6 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	c.PasswordHash = string(hash)
	return nil
}

// VerifyPassword checks a plaintext password against the stored bcrypt hash.
func (c *Config) VerifyPassword(plain string) bool {
	if c.PasswordHash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(c.PasswordHash), []byte(plain)) == nil
}

// RandomPassword generates a URL-safe random password.
func RandomPassword(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			b[i] = alphabet[i%len(alphabet)]
			continue
		}
		b[i] = alphabet[idx.Int64()]
	}
	return string(b)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomPort() int {
	n, err := rand.Int(rand.Reader, big.NewInt(40000))
	if err != nil {
		return 18443
	}
	return 15000 + int(n.Int64())
}
