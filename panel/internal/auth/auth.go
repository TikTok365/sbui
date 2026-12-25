package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"sbui/panel/internal/config"
)

const SessionCookieName = "sbui_session"

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many failed login attempts, please try again later")
)

type sessionPayload struct {
	User string `json:"u"`
	Exp  int64  `json:"exp"`
}

type failRecord struct {
	count       int
	firstFailAt time.Time
	blockedAt   time.Time
}

// Manager handles session signing/verification, login rate limiting, and password updates.
type Manager struct {
	mu           sync.Mutex
	cfg          *config.Config
	cfgPath      string
	fails        map[string]*failRecord
	maxFails     int
	window       time.Duration
	blockDur     time.Duration
	nowFn        func() time.Time
	cookiePath   string
	cookieSecure bool
}

// NewManager creates an auth manager bound to the given config.
func NewManager(cfg *config.Config, cfgPath string) *Manager {
	return &Manager{
		cfg:        cfg,
		cfgPath:    cfgPath,
		fails:      make(map[string]*failRecord),
		maxFails:   5,
		window:     10 * time.Minute,
		blockDur:   5 * time.Minute,
		nowFn:      time.Now,
		cookiePath: config.NormalizeBasePath(cfg.BasePath),
	}
}

// SetCookieSecure toggles the Secure attribute on issued cookies (e.g. behind HTTPS).
func (m *Manager) SetCookieSecure(secure bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cookieSecure = secure
}

// ClientIP extracts the client IP for rate limiting.
func ClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// Login validates credentials with per-IP rate limiting and issues a signed session token.
func (m *Manager) Login(ip, username, password string) (string, time.Time, error) {
	m.mu.Lock()
	now := m.nowFn()
	if rec, ok := m.fails[ip]; ok {
		if !rec.blockedAt.IsZero() && now.Sub(rec.blockedAt) < m.blockDur {
			m.mu.Unlock()
			return "", time.Time{}, ErrRateLimited
		}
		if now.Sub(rec.firstFailAt) > m.window {
			delete(m.fails, ip)
		}
	}
	expectedUser := m.cfg.Username
	okPass := m.cfg.VerifyPassword(password)
	secret := m.cfg.SessionSecret
	ttl := time.Duration(m.cfg.SessionTTLSec) * time.Second
	m.mu.Unlock()

	if username != expectedUser || !okPass {
		m.recordFailure(ip, now)
		return "", time.Time{}, ErrInvalidCredentials
	}

	m.mu.Lock()
	delete(m.fails, ip)
	m.mu.Unlock()

	exp := now.Add(ttl)
	token := signToken(secret, sessionPayload{User: username, Exp: exp.Unix()})
	return token, exp, nil
}

func (m *Manager) recordFailure(ip string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.fails[ip]
	if !ok || now.Sub(rec.firstFailAt) > m.window {
		m.fails[ip] = &failRecord{count: 1, firstFailAt: now}
		return
	}
	rec.count++
	if rec.count >= m.maxFails {
		rec.blockedAt = now
	}
}

// SetSessionCookie writes the HttpOnly + SameSite=Lax cookie.
func (m *Manager) SetSessionCookie(w http.ResponseWriter, token string, exp time.Time) {
	m.mu.Lock()
	path := m.cookiePath
	secure := m.cookieSecure
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     path,
		Expires:  exp,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

// ClearSessionCookie removes the session cookie.
func (m *Manager) ClearSessionCookie(w http.ResponseWriter) {
	m.mu.Lock()
	path := m.cookiePath
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// VerifyRequest checks the request cookie and returns the authenticated username.
func (m *Manager) VerifyRequest(r *http.Request) (string, bool) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	m.mu.Lock()
	secret := m.cfg.SessionSecret
	expectedUser := m.cfg.Username
	now := m.nowFn()
	m.mu.Unlock()

	p, ok := verifyToken(secret, c.Value, now)
	if !ok || p.User != expectedUser {
		return "", false
	}
	return p.User, true
}

// ChangePassword verifies the current password, updates the hash, and persists config.
func (m *Manager) ChangePassword(oldPass, newPass string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.VerifyPassword(oldPass) {
		return ErrInvalidCredentials
	}
	if err := m.cfg.SetPassword(newPass); err != nil {
		return err
	}
	// Rotate session secret to invalidate existing sessions
	if m.cfgPath != "" {
		return config.Save(m.cfgPath, m.cfg)
	}
	return nil
}

// ResetPassword overwrites password (and optionally username) without requiring the old password.
func (m *Manager) ResetPassword(newUser, newPass string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(newUser) != "" {
		m.cfg.Username = strings.TrimSpace(newUser)
	}
	if err := m.cfg.SetPassword(newPass); err != nil {
		return err
	}
	if m.cfgPath != "" {
		return config.Save(m.cfgPath, m.cfg)
	}
	return nil
}

func signToken(secret string, p sessionPayload) string {
	data, _ := json.Marshal(p)
	encoded := base64.RawURLEncoding.EncodeToString(data)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig
}

func verifyToken(secret, token string, now time.Time) (sessionPayload, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return sessionPayload{}, false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return sessionPayload{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return sessionPayload{}, false
	}
	var p sessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return sessionPayload{}, false
	}
	if now.Unix() >= p.Exp {
		return sessionPayload{}, false
	}
	return p, true
}
