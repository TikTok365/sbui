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
	if created.Listen != "0.0.0.0" {
		t.Fatalf("expected default listen 0.0.0.0, got %q", created.Listen)
	}
	if !strings.Contains(created.ShareURL, "203.0.113.10") {
		t.Fatalf("expected IPv4 host in share_url, got %q", created.ShareURL)
	}

	// 1b. Verify GET /api/protocols returns exact 20 pure names without parentheses
	protoRec := doReq(srv, http.MethodGet, "/api/protocols", nil, cookies)
	if protoRec.Code != http.StatusOK {
		t.Fatalf("GET /api/protocols: %d", protoRec.Code)
	}
	var protoResp struct {
		Protocols []map[string]string `json:"protocols"`
	}
	if err := json.Unmarshal(protoRec.Body.Bytes(), &protoResp); err != nil {
		t.Fatalf("decode protocols: %v", err)
	}
	if len(protoResp.Protocols) != 20 {
		t.Fatalf("expected 20 protocols, got %d", len(protoResp.Protocols))
	}
	for _, p := range protoResp.Protocols {
		if strings.ContainsAny(p["label"], "()") {
			t.Fatalf("protocol label %q contains parentheses", p["label"])
		}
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

func TestUtilsGenAndDisabledCustomRealityNode(t *testing.T) {
	srv, cfg, cookies := setupTestServer(t)

	// 1. Test GET /api/utils/gen for all types
	for _, typ := range []string{"uuid", "password", "ss2022", "reality", "shortid", "port"} {
		rec := doReq(srv, http.MethodGet, "/api/utils/gen?type="+typ, nil, cookies)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/utils/gen?type=%s failed: %d %s", typ, rec.Code, rec.Body.String())
		}
	}
	// Test POST /api/utils/generate for reality keypair
	genRec := doReq(srv, http.MethodPost, "/api/utils/generate", map[string]string{"type": "reality"}, cookies)
	if genRec.Code != http.StatusOK {
		t.Fatalf("POST /api/utils/generate failed: %d %s", genRec.Code, genRec.Body.String())
	}
	var kp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	_ = json.Unmarshal(genRec.Body.Bytes(), &kp)
	if kp.PrivateKey == "" || kp.PublicKey == "" {
		t.Fatalf("expected non-empty reality keypair: %+v", kp)
	}

	// 2. Create disabled VLESS-REALITY node with full custom params
	expireFuture := time.Now().Add(7 * 24 * time.Hour).Unix()
	createRec := doReq(srv, http.MethodPost, "/api/nodes", map[string]any{
		"protocol":         protocol.ProtoVLESSReality,
		"tag":              "custom-reality",
		"listen":           "0.0.0.0",
		"port":             4435,
		"enabled":          false,
		"sniff":            false,
		"flow":             "xtls-rprx-vision",
		"sni":              "www.apple.com",
		"handshake_server": "www.icloud.com",
		"handshake_port":   8443,
		"private_key":      kp.PrivateKey,
		"short_id":         "deadbeef",
		"fingerprint":      "safari",
		"quota_gb":         10.5,
		"expire_at":        expireFuture,
		"reset_day":        15,
	}, cookies)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create disabled reality: %d %s", createRec.Code, createRec.Body.String())
	}
	var created protocol.Spec
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	if created.Enabled {
		t.Fatalf("expected created node disabled")
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfDir, ".disabled", created.ID)); err != nil {
		t.Fatalf("expected node file in .disabled/: %v", err)
	}
	if created.Listen != "0.0.0.0" || created.Sniff == nil || *created.Sniff != false {
		t.Fatalf("listen/sniff mismatch: listen=%q sniff=%v", created.Listen, created.Sniff)
	}
	if created.HandshakeServer != "www.icloud.com" || created.HandshakePort != 8443 {
		t.Fatalf("handshake mismatch: %q:%d", created.HandshakeServer, created.HandshakePort)
	}
	if created.ShortID != "deadbeef" || created.Fingerprint != "safari" || created.PublicKey != kp.PublicKey {
		t.Fatalf("reality fields mismatch: sid=%q fp=%q pbk=%q", created.ShortID, created.Fingerprint, created.PublicKey)
	}
	if created.QuotaBytes <= 0 || created.ExpireAt != expireFuture || created.ResetDay != 15 {
		t.Fatalf("quota/expire/reset mismatch: quota=%d expire=%d reset=%d", created.QuotaBytes, created.ExpireAt, created.ResetDay)
	}
	if !strings.Contains(created.ShareURL, "fp=safari") {
		t.Fatalf("expected share_url to include fp=safari: %s", created.ShareURL)
	}

	// 3. Toggle enabled -> moves back to active conf dir
	toggleRec := doReq(srv, http.MethodPost, "/api/nodes/"+created.ID+"/toggle", map[string]bool{"enabled": true}, cookies)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle on failed: %d %s", toggleRec.Code, toggleRec.Body.String())
	}
	var toggled protocol.Spec
	_ = json.Unmarshal(toggleRec.Body.Bytes(), &toggled)
	if !toggled.Enabled {
		t.Fatalf("expected enabled after toggle on")
	}

	// 4. Explicit empty flow clears flow on update
	updRec := doReq(srv, http.MethodPut, "/api/nodes/"+created.ID, map[string]any{
		"protocol":         protocol.ProtoVLESSReality,
		"tag":              "custom-reality",
		"listen":           "0.0.0.0",
		"port":             4436,
		"flow":             "",
		"sni":              "www.cloudflare.com",
		"handshake_server": "www.cloudflare.com",
		"handshake_port":   443,
		"private_key":      kp.PrivateKey,
		"short_id":         "deadbeef",
		"fingerprint":      "firefox",
	}, cookies)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update failed: %d %s", updRec.Code, updRec.Body.String())
	}
	var updated protocol.Spec
	_ = json.Unmarshal(updRec.Body.Bytes(), &updated)
	if updated.Port != 4436 || updated.Flow != "" || updated.SNI != "www.cloudflare.com" || updated.Fingerprint != "firefox" {
		t.Fatalf("updated mismatch: %+v", updated)
	}

	// 5. Expired node cannot be manually toggled ON (returns explicit Chinese error)
	past := time.Now().Add(-24 * time.Hour).Unix()
	_ = doReq(srv, http.MethodPut, "/api/nodes/"+created.ID+"/quota", map[string]any{
		"quota_bytes": 0,
		"expire_at":   past,
		"reset_day":   0,
	}, cookies)
	errRec := doReq(srv, http.MethodPost, "/api/nodes/"+created.ID+"/toggle", map[string]bool{"enabled": true}, cookies)
	if errRec.Code != http.StatusBadRequest || !strings.Contains(errRec.Body.String(), "到期") {
		t.Fatalf("expected 400 with expiry hint, got %d %s", errRec.Code, errRec.Body.String())
	}
}
