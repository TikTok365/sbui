package auth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"sbui/panel/internal/config"
)

func TestAuthLoginRateLimitAndCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.BasePath = "/secret/"
	if err := cfg.SetPassword("SuperSecret123"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr := NewManager(cfg, cfgPath)
	now := time.Now()
	mgr.nowFn = func() time.Time { return now }

	// Wrong password 5 times triggers rate limit
	for i := 0; i < 5; i++ {
		if _, _, err := mgr.Login("1.2.3.4", "admin", "wrong"); err != ErrInvalidCredentials {
			t.Fatalf("attempt %d: got %v want ErrInvalidCredentials", i+1, err)
		}
	}
	if _, _, err := mgr.Login("1.2.3.4", "admin", "SuperSecret123"); err != ErrRateLimited {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}

	// Different IP succeeds and cookie verifies
	token, exp, err := mgr.Login("5.6.7.8", "admin", "SuperSecret123")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	rec := httptest.NewRecorder()
	mgr.SetSessionCookie(rec, token, exp)
	resp := rec.Result()
	cookies := resp.Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected cookie attributes: %+v", cookies)
	}

	req := httptest.NewRequest(http.MethodGet, "/secret/api/nodes", nil)
	req.AddCookie(cookies[0])
	user, ok := mgr.VerifyRequest(req)
	if !ok || user != "admin" {
		t.Fatalf("VerifyRequest failed: ok=%v user=%q", ok, user)
	}

	// Change password persists and works
	if err := mgr.ChangePassword("SuperSecret123", "NewPass456"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, _, err := mgr.Login("9.9.9.9", "admin", "NewPass456"); err != nil {
		t.Fatalf("login with new password failed: %v", err)
	}
}
