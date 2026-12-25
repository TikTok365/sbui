package web

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sbui/panel/internal/adapter"
	"sbui/panel/internal/auth"
	"sbui/panel/internal/config"
	"sbui/panel/internal/protocol"
	"sbui/panel/internal/traffic"
)

func setupTestServer(t *testing.T) (*Server, *config.Config, []*http.Cookie) {
	t.Helper()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	cfgPath := filepath.Join(dir, "config.json")
	trafficPath := filepath.Join(dir, "traffic.json")

	cfg := config.DefaultConfig()
	cfg.BasePath = "/"
	cfg.Username = "admin"
	cfg.ConfDir = confDir
	cfg.LogFile = filepath.Join(dir, "access.log")
	cfg.MockMode = true
	cfg.PublicHost = "203.0.113.10"
	cfg.TrafficFile = trafficPath
	if err := cfg.SetPassword("secret123"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save config: %v", err)
	}

	authMgr := auth.NewManager(cfg, cfgPath)
	core := adapter.NewSingBoxAdapter(cfg)
	store, err := traffic.NewStore(trafficPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	tm := traffic.NewManager(store, traffic.NoopCollector{}, core, time.Minute)
	srv := NewServer(cfg, authMgr, core, tm, "v1.0.0-test")

	// Login to acquire session cookie
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret123"})
	req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(loginBody))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	return srv, cfg, rec.Result().Cookies()
}

func doReq(srv *Server, method, path string, body any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestNodeQRAndTrafficQuotaAPI(t *testing.T) {
	srv, cfg, cookies := setupTestServer(t)

	// 1. Create a VLESS-REALITY node
	createRec := doReq(srv, http.MethodPost, "/api/nodes", map[string]any{
		"protocol": protocol.ProtoVLESSReality,
		"port":     4430,
		"tag":      "reality-test",
		"sni":      "www.cloudflare.com",
	}, cookies)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", createRec.Code, createRec.Body.String())
	}
	var created protocol.Spec
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if !created.Enabled {
		t.Fatalf("expected newly created node enabled")
	}

	// 2. GET /api/nodes/{name}/qr returns valid image/svg+xml
	qrRec := doReq(srv, http.MethodGet, "/api/nodes/"+created.Tag+"/qr?ecc=L", nil, cookies)
	if qrRec.Code != http.StatusOK {
		t.Fatalf("GET qr: %d %s", qrRec.Code, qrRec.Body.String())
	}
	if ct := qrRec.Header().Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
		t.Fatalf("unexpected content-type: %s", ct)
	}
	if err := xml.Unmarshal(qrRec.Body.Bytes(), new(any)); err != nil {
		t.Fatalf("QR response is invalid XML: %v", err)
	}

	// Also verify generic /api/qr?text=...
	gqrRec := doReq(srv, http.MethodGet, "/api/qr?text=https%3A%2F%2Fexample.com%2Fsub&ecc=M", nil, cookies)
	if gqrRec.Code != http.StatusOK || !strings.Contains(gqrRec.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("GET /api/qr failed: %d", gqrRec.Code)
	}

	// 3. PUT /api/nodes/{name}/quota
	quotaRec := doReq(srv, http.MethodPut, "/api/nodes/"+created.ID+"/quota", map[string]any{
		"quota_bytes": 1024,
		"expire_at":   0,
		"reset_day":   1,
	}, cookies)
	if quotaRec.Code != http.StatusOK {
		t.Fatalf("PUT quota: %d %s", quotaRec.Code, quotaRec.Body.String())
	}

	// 4. Simulate over-quota traffic -> auto disable (moved to .disabled/, NOT deleted)
	addRec := doReq(srv, http.MethodPost, "/api/nodes/"+created.Tag+"/traffic/add", map[string]any{
		"upload":   600,
		"download": 600,
	}, cookies)
	if addRec.Code != http.StatusOK {
		t.Fatalf("POST traffic/add: %d %s", addRec.Code, addRec.Body.String())
	}
	var afterAdd protocol.Spec
	_ = json.Unmarshal(addRec.Body.Bytes(), &afterAdd)
	if afterAdd.Enabled || !afterAdd.DisabledByQuota {
		t.Fatalf("expected disabled_by_quota=true & enabled=false, got %+v", afterAdd)
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfDir, ".disabled", created.ID)); err != nil {
		t.Fatalf("expected node config moved to .disabled/: %v", err)
	}

	// 5. GET /api/nodes includes traffic & quota fields
	listRec := doReq(srv, http.MethodGet, "/api/nodes", nil, cookies)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET nodes: %d", listRec.Code)
	}
	var listResp struct {
		Nodes []protocol.Spec `json:"nodes"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(listResp.Nodes))
	}
	n := listResp.Nodes[0]
	if n.Upload != 600 || n.Download != 600 || n.QuotaBytes != 1024 || n.ResetDay != 1 || !n.DisabledByQuota || n.Enabled {
		t.Fatalf("unexpected node fields: %+v", n)
	}

	// 6. GET /api/status summarizes traffic
	statusRec := doReq(srv, http.MethodGet, "/api/status", nil, cookies)
	var statusResp struct {
		Traffic traffic.Summary `json:"traffic"`
	}
	_ = json.Unmarshal(statusRec.Body.Bytes(), &statusResp)
	if statusResp.Traffic.TotalUpload != 600 || statusResp.Traffic.TotalDownload != 600 || statusResp.Traffic.QuotaDisabled != 1 {
		t.Fatalf("unexpected traffic summary: %+v", statusResp.Traffic)
	}

	// 7. POST /api/nodes/{name}/traffic/reset -> auto-recovery
	resetRec := doReq(srv, http.MethodPost, "/api/nodes/"+created.Tag+"/traffic/reset", nil, cookies)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("POST traffic/reset: %d %s", resetRec.Code, resetRec.Body.String())
	}
	var afterReset protocol.Spec
	_ = json.Unmarshal(resetRec.Body.Bytes(), &afterReset)
	if !afterReset.Enabled || afterReset.DisabledByQuota || afterReset.Total != 0 {
		t.Fatalf("expected auto-recovery after reset, got %+v", afterReset)
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfDir, created.ID)); err != nil {
		t.Fatalf("expected node file moved back to conf dir: %v", err)
	}

	// 8. Manual toggle off / on
	toggleRec := doReq(srv, http.MethodPost, "/api/nodes/"+created.ID+"/toggle", map[string]bool{"enabled": false}, cookies)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle off: %d", toggleRec.Code)
	}
	var afterToggle protocol.Spec
	_ = json.Unmarshal(toggleRec.Body.Bytes(), &afterToggle)
	if afterToggle.Enabled {
		t.Fatalf("expected disabled after manual toggle off")
	}
}
