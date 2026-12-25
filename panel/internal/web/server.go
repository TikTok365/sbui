package web

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sbui/panel/internal/adapter"
	"sbui/panel/internal/auth"
	"sbui/panel/internal/config"
	"sbui/panel/internal/protocol"
	"sbui/panel/internal/qr"
	"sbui/panel/internal/subscription"
	"sbui/panel/internal/sysinfo"
	"sbui/panel/internal/traffic"
	webassets "sbui/panel/web"
)

// Server wires REST API, SSE log streaming, auth middleware, and the embedded SPA.
type Server struct {
	cfg     *config.Config
	auth    *auth.Manager
	core    adapter.CoreAdapter
	traffic *traffic.Manager
	sys     *sysinfo.Collector
	mux     *http.ServeMux
	base    string
	version string
}

// NewServer creates a ready-to-serve HTTP handler mounted under cfg.BasePath.
func NewServer(cfg *config.Config, authMgr *auth.Manager, core adapter.CoreAdapter, trafficMgr *traffic.Manager, version string) *Server {
	if trafficMgr == nil {
		store, _ := traffic.NewStore("")
		trafficMgr = traffic.NewManager(store, traffic.NoopCollector{}, core, 30*time.Second)
	}
	s := &Server{
		cfg:     cfg,
		auth:    authMgr,
		core:    core,
		traffic: trafficMgr,
		sys:     sysinfo.NewCollector(cfg.PublicHost, cfg.MockMode),
		mux:     http.NewServeMux(),
		base:    config.NormalizeBasePath(cfg.BasePath),
		version: version,
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Basic security headers.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	// Enforce base path prefix so random path hides the panel from casual scans.
	if s.base != "/" {
		trimmedBase := strings.TrimSuffix(s.base, "/")
		if r.URL.Path == trimmedBase {
			http.Redirect(w, r, s.base, http.StatusFound)
			return
		}
		if !strings.HasPrefix(r.URL.Path, s.base) {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + strings.TrimPrefix(r.URL.Path, s.base)
		s.mux.ServeHTTP(w, r2)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Public auth endpoints
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/session", s.handleSession)

	// Protected API endpoints
	s.mux.HandleFunc("GET /api/status", s.requireAuth(s.handleStatus))
	s.mux.HandleFunc("GET /api/protocols", s.requireAuth(s.handleProtocols))
	s.mux.HandleFunc("GET /api/utils/gen", s.requireAuth(s.handleUtilsGen))
	s.mux.HandleFunc("POST /api/utils/generate", s.requireAuth(s.handleUtilsGenerate))
	s.mux.HandleFunc("GET /api/nodes", s.requireAuth(s.handleListNodes))
	s.mux.HandleFunc("POST /api/nodes", s.requireAuth(s.handleCreateNode))
	s.mux.HandleFunc("PUT /api/nodes/{id}", s.requireAuth(s.handleUpdateNode))
	s.mux.HandleFunc("DELETE /api/nodes/{id}", s.requireAuth(s.handleDeleteNode))
	s.mux.HandleFunc("GET /api/nodes/{name}/qr", s.requireAuth(s.handleNodeQR))
	s.mux.HandleFunc("GET /api/qr", s.requireAuth(s.handleGenericQR))
	s.mux.HandleFunc("PUT /api/nodes/{name}/quota", s.requireAuth(s.handleUpdateQuota))
	s.mux.HandleFunc("POST /api/nodes/{name}/traffic/reset", s.requireAuth(s.handleResetTraffic))
	s.mux.HandleFunc("POST /api/nodes/{name}/traffic/add", s.requireAuth(s.handleAddTraffic))
	s.mux.HandleFunc("POST /api/nodes/{name}/toggle", s.requireAuth(s.handleToggleNode))
	s.mux.HandleFunc("POST /api/core/restart", s.requireAuth(s.handleRestartCore))
	s.mux.HandleFunc("POST /api/core/validate", s.requireAuth(s.handleValidateCore))
	s.mux.HandleFunc("GET /api/sub/{format}", s.requireAuth(s.handleSubscription))
	s.mux.HandleFunc("GET /api/logs", s.requireAuth(s.handleLogs))
	s.mux.HandleFunc("GET /api/logs/stream", s.requireAuth(s.handleLogsStream))
	s.mux.HandleFunc("POST /api/password", s.requireAuth(s.handleChangePassword))

	// Embedded static SPA
	subFS, err := fs.Sub(webassets.Assets, ".")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(subFS))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.auth.VerifyRequest(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	token, exp, err := s.auth.Login(auth.ClientIP(r), req.Username, req.Password)
	if err != nil {
		status := http.StatusUnauthorized
		if err == auth.ErrRateLimited {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.auth.SetSessionCookie(w, token, exp)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"username": req.Username,
		"expires":  exp.Unix(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	user, ok := s.auth.VerifyRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": ok,
		"username":      user,
		"version":       s.version,
		"base_path":     s.base,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	nodes, _ := s.core.ListNodes()
	enabledCount := 0
	disabledCount := 0
	for _, n := range nodes {
		if n.Enabled {
			enabledCount++
		} else {
			disabledCount++
		}
	}
	sum := s.traffic.Store().Summary()
	writeJSON(w, http.StatusOK, map[string]any{
		"version":           s.version,
		"core":              s.core.Status(),
		"sys":               s.sys.Collect(),
		"node_count":        len(nodes),
		"enabled_count":     enabledCount,
		"disabled_count":    disabledCount,
		"traffic":           sum,
		"clash_api_enabled": strings.TrimSpace(s.cfg.ClashAPIURL) != "",
		"conf_dir":          s.cfg.ConfDir,
		"mock_mode":         s.cfg.MockMode,
	})
}

func (s *Server) handleProtocols(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"protocols": protocol.ListSupported(),
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.core.ListNodes()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	host := s.serverHost(r)
	for _, n := range nodes {
		s.enrichNode(n, host)
	}
	if nodes == nil {
		nodes = []*protocol.Spec{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":       nodes,
		"server_host": host,
	})
}

type nodeSaveRequest struct {
	protocol.Spec
	Enabled    *bool    `json:"enabled"`
	QuotaBytes *int64   `json:"quota_bytes"`
	QuotaGB    *float64 `json:"quota_gb"`
	ExpireAt   *int64   `json:"expire_at"`
	ResetDay   *int     `json:"reset_day"`
	FlowRaw    *string  `json:"-"`
}

func decodeNodeSaveRequest(body io.Reader) (*nodeSaveRequest, error) {
	rawBytes, err := io.ReadAll(io.LimitReader(body, 64*1024))
	if err != nil {
		return nil, err
	}
	var req nodeSaveRequest
	if err := json.Unmarshal(rawBytes, &req); err != nil {
		return nil, err
	}
	// Detect explicit empty flow so user can clear flow on VLESS-REALITY.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawBytes, &rawMap); err == nil {
		if rawFlow, ok := rawMap["flow"]; ok {
			var fv string
			if err := json.Unmarshal(rawFlow, &fv); err == nil && fv == "" {
				req.Spec.Flow = "none"
			}
		}
	}
	return &req, nil
}

func (s *Server) saveNodeWithExtras(req *nodeSaveRequest, id string, defaultEnabled bool) (*protocol.Spec, error) {
	spec := &req.Spec
	spec.ID = id
	enabled := defaultEnabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var saved *protocol.Spec
	var err error
	if sba, ok := s.core.(interface {
		SaveNodeWithState(spec *protocol.Spec, enabled bool) (*protocol.Spec, error)
	}); ok {
		saved, err = sba.SaveNodeWithState(spec, enabled)
	} else {
		saved, err = s.core.SaveNode(spec)
		if err == nil && !enabled {
			_ = s.core.SetNodeEnabled(saved.ID, false)
			saved.Enabled = false
		}
	}
	if err != nil {
		return nil, err
	}

	// Persist client-side fingerprint metadata without polluting sing-box JSON.
	if spec.Fingerprint != "" || saved.Protocol == protocol.ProtoVLESSReality || saved.Protocol == protocol.ProtoVLESSHTTP2Reality {
		fp := spec.Fingerprint
		if fp == "" {
			fp = saved.Fingerprint
		}
		if fp != "" {
			_ = s.traffic.Store().SetFingerprint(saved.Tag, fp, time.Now())
		}
	}

	// Sync quota / expire / reset_day if provided.
	if req.QuotaBytes != nil || req.QuotaGB != nil || req.ExpireAt != nil || req.ResetDay != nil {
		existing := s.traffic.Store().Get(saved.Tag)
		quotaBytes := existing.QuotaBytes
		if req.QuotaBytes != nil {
			quotaBytes = *req.QuotaBytes
		} else if req.QuotaGB != nil {
			if *req.QuotaGB > 0 {
				quotaBytes = int64(*req.QuotaGB * 1024 * 1024 * 1024)
			} else {
				quotaBytes = 0
			}
		}
		expireAt := existing.ExpireAt
		if req.ExpireAt != nil {
			expireAt = *req.ExpireAt
		}
		resetDay := existing.ResetDay
		if req.ResetDay != nil {
			resetDay = *req.ResetDay
		}
		if _, err := s.traffic.UpdateQuota(saved.ID, saved.Tag, quotaBytes, expireAt, resetDay); err != nil {
			return nil, err
		}
		if updated, err := s.core.GetNode(saved.ID); err == nil && updated != nil {
			saved = updated
		}
	}
	return saved, nil
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	req, err := decodeNodeSaveRequest(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	saved, err := s.saveNodeWithExtras(req, "", true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.enrichNode(saved, s.serverHost(r))
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decodeNodeSaveRequest(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	defaultEnabled := true
	if existing, err := s.core.GetNode(id); err == nil && existing != nil {
		defaultEnabled = existing.Enabled
	}
	saved, err := s.saveNodeWithExtras(req, id, defaultEnabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.enrichNode(saved, s.serverHost(r))
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, _ := s.findNode(id)
	if err := s.core.DeleteNode(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if existing != nil {
		_ = s.traffic.Store().Delete(existing.Tag)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleNodeQR(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	node, err := s.findNode(name)
	if err != nil || node == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	shareURL := protocol.ShareURL(node, s.serverHost(r))
	if shareURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot build share URL for node"})
		return
	}
	level := qr.ParseLevel(r.URL.Query().Get("ecc"))
	svg, err := qr.EncodeSVG(shareURL, level, 4)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(svg))
}

func (s *Server) handleGenericQR(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("text")
	if strings.TrimSpace(text) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing text query parameter"})
		return
	}
	level := qr.ParseLevel(r.URL.Query().Get("ecc"))
	svg, err := qr.EncodeSVG(text, level, 4)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(svg))
}

func (s *Server) handleUpdateQuota(w http.ResponseWriter, r *http.Request) {
	node, err := s.findNode(r.PathValue("name"))
	if err != nil || node == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	var req struct {
		QuotaBytes int64 `json:"quota_bytes"`
		ExpireAt   int64 `json:"expire_at"`
		ResetDay   int   `json:"reset_day"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if _, err := s.traffic.UpdateQuota(node.ID, node.Tag, req.QuotaBytes, req.ExpireAt, req.ResetDay); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated, err := s.core.GetNode(node.ID)
	if err == nil && updated != nil {
		node = updated
	}
	s.enrichNode(node, s.serverHost(r))
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleResetTraffic(w http.ResponseWriter, r *http.Request) {
	node, err := s.findNode(r.PathValue("name"))
	if err != nil || node == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	if _, err := s.traffic.ResetTraffic(node.ID, node.Tag); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	updated, err := s.core.GetNode(node.ID)
	if err == nil && updated != nil {
		node = updated
	}
	s.enrichNode(node, s.serverHost(r))
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleAddTraffic(w http.ResponseWriter, r *http.Request) {
	node, err := s.findNode(r.PathValue("name"))
	if err != nil || node == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	var req struct {
		Upload   int64 `json:"upload"`
		Download int64 `json:"download"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if _, err := s.traffic.InjectTraffic(node.ID, node.Tag, req.Upload, req.Download); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	updated, err := s.core.GetNode(node.ID)
	if err == nil && updated != nil {
		node = updated
	}
	s.enrichNode(node, s.serverHost(r))
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleToggleNode(w http.ResponseWriter, r *http.Request) {
	node, err := s.findNode(r.PathValue("name"))
	if err != nil || node == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	target := !node.Enabled
	if req.Enabled != nil {
		target = *req.Enabled
	}
	if target {
		rec := s.traffic.Store().Get(node.Tag)
		if rec.ExpireAt > 0 && time.Now().Unix() >= rec.ExpireAt {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "节点已到期，请先修改到期时间或清零到期后再启用"})
			return
		}
		if rec.QuotaBytes > 0 && (rec.Upload+rec.Download) >= rec.QuotaBytes {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "节点流量已超额，请先重置流量或调大配额后再启用"})
			return
		}
	}
	if err := s.core.SetNodeEnabled(node.ID, target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if target {
		_ = s.traffic.ClearQuotaFlag(node.Tag)
	}
	updated, err := s.core.GetNode(node.ID)
	if err == nil && updated != nil {
		node = updated
	}
	s.enrichNode(node, s.serverHost(r))
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleUtilsGen(w http.ResponseWriter, r *http.Request) {
	typ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	method := strings.TrimSpace(r.URL.Query().Get("method"))
	s.writeGeneratedValue(w, typ, method)
}

func (s *Server) handleUtilsGenerate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type   string `json:"type"`
		Method string `json:"method"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	s.writeGeneratedValue(w, strings.ToLower(strings.TrimSpace(req.Type)), strings.TrimSpace(req.Method))
}

func (s *Server) writeGeneratedValue(w http.ResponseWriter, typ, method string) {
	switch typ {
	case "uuid":
		v := protocol.NewUUID()
		writeJSON(w, http.StatusOK, map[string]any{"type": typ, "value": v, "uuid": v})
	case "password":
		var v string
		if method != "" {
			v = protocol.GenerateSSPassword(method)
		} else {
			v = protocol.NewUUID()
		}
		writeJSON(w, http.StatusOK, map[string]any{"type": typ, "value": v, "password": v})
	case "ss2022":
		if method == "" {
			method = "2022-blake3-aes-256-gcm"
		}
		v := protocol.GenerateSSPassword(method)
		writeJSON(w, http.StatusOK, map[string]any{"type": typ, "method": method, "value": v, "password": v})
	case "reality":
		priv, pub, err := protocol.GenerateRealityKeypair()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"type": typ, "private_key": priv, "public_key": pub})
	case "shortid", "short_id":
		v := protocol.RandomHex(8)
		writeJSON(w, http.StatusOK, map[string]any{"type": "shortid", "value": v, "short_id": v})
	case "port":
		p := s.pickUnusedPort()
		writeJSON(w, http.StatusOK, map[string]any{"type": typ, "value": p, "port": p})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported type: use uuid | password | ss2022 | reality | shortid | port"})
	}
}

func (s *Server) pickUnusedPort() int {
	used := make(map[int]bool)
	if nodes, err := s.core.ListNodes(); err == nil {
		for _, n := range nodes {
			used[n.Port] = true
		}
	}
	for i := 0; i < 64; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(50000))
		if err != nil {
			break
		}
		p := 10000 + int(n.Int64())
		if !used[p] {
			return p
		}
	}
	return 44300
}

func (s *Server) findNode(name string) (*protocol.Spec, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("empty name")
	}
	if n, err := s.core.GetNode(name); err == nil && n != nil {
		return n, nil
	}
	nodes, err := s.core.ListNodes()
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.ID == name || n.ID == name+".json" || n.Tag == name {
			return n, nil
		}
	}
	return nil, fmt.Errorf("node not found: %s", name)
}

func (s *Server) enrichNode(n *protocol.Spec, host string) {
	rec := s.traffic.Store().Get(n.Tag)
	if rec.Fingerprint != "" {
		n.Fingerprint = rec.Fingerprint
	}
	n.ShareURL = protocol.ShareURL(n, host)
	n.Upload = rec.Upload
	n.Download = rec.Download
	n.Total = rec.Upload + rec.Download
	n.QuotaBytes = rec.QuotaBytes
	n.ExpireAt = rec.ExpireAt
	n.ResetDay = rec.ResetDay
	n.DisabledByQuota = rec.DisabledByQuota
}

func (s *Server) handleRestartCore(w http.ResponseWriter, r *http.Request) {
	if err := s.core.Restart(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.core.Status()})
}

func (s *Server) handleValidateCore(w http.ResponseWriter, r *http.Request) {
	if err := s.core.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"ok": "false", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.PathValue("format"))
	nodes, err := s.core.ListNodes()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	host := s.serverHost(r)
	switch format {
	case "uri", "base64", "v2ray":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(subscription.FormatURIList(nodes, host)))
	case "singbox", "sing-box", "json":
		data, err := subscription.FormatSingBoxJSON(nodes, host)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(data)
	case "clash", "mihomo", "yaml":
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(subscription.FormatClashYAML(nodes, host)))
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "supported formats: uri | singbox | clash"})
	}
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	linesParam := 100
	if q := r.URL.Query().Get("lines"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 1000 {
			linesParam = n
		}
	}
	lines, err := s.core.TailLog(linesParam)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file":  s.core.LogFilePath(),
		"lines": lines,
	})
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	sendSnapshot := func() {
		lines, err := s.core.TailLog(120)
		if err != nil {
			return
		}
		b, _ := json.Marshal(lines)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	sendSnapshot()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			sendSnapshot()
		}
	}
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if err := s.auth.ChangePassword(req.OldPassword, req.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) serverHost(r *http.Request) string {
	if h := strings.TrimSpace(r.URL.Query().Get("host")); h != "" {
		return h
	}
	return s.sys.PublicIP()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
