package web

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sbui/panel/internal/adapter"
	"sbui/panel/internal/auth"
	"sbui/panel/internal/config"
	"sbui/panel/internal/protocol"
	"sbui/panel/internal/subscription"
	"sbui/panel/internal/sysinfo"
	webassets "sbui/panel/web"
)

// Server wires REST API, SSE log streaming, auth middleware, and the embedded SPA.
type Server struct {
	cfg     *config.Config
	auth    *auth.Manager
	core    adapter.CoreAdapter
	sys     *sysinfo.Collector
	mux     *http.ServeMux
	base    string
	version string
}

// NewServer creates a ready-to-serve HTTP handler mounted under cfg.BasePath.
func NewServer(cfg *config.Config, authMgr *auth.Manager, core adapter.CoreAdapter, version string) *Server {
	s := &Server{
		cfg:     cfg,
		auth:    authMgr,
		core:    core,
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
	s.mux.HandleFunc("GET /api/nodes", s.requireAuth(s.handleListNodes))
	s.mux.HandleFunc("POST /api/nodes", s.requireAuth(s.handleCreateNode))
	s.mux.HandleFunc("PUT /api/nodes/{id}", s.requireAuth(s.handleUpdateNode))
	s.mux.HandleFunc("DELETE /api/nodes/{id}", s.requireAuth(s.handleDeleteNode))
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
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    s.version,
		"core":       s.core.Status(),
		"sys":        s.sys.Collect(),
		"node_count": len(nodes),
		"conf_dir":   s.cfg.ConfDir,
		"mock_mode":  s.cfg.MockMode,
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
		n.ShareURL = protocol.ShareURL(n, host)
	}
	if nodes == nil {
		nodes = []*protocol.Spec{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":       nodes,
		"server_host": host,
	})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var spec protocol.Spec
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	spec.ID = "" // Force fresh filename generation on create
	saved, err := s.core.SaveNode(&spec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	saved.ShareURL = protocol.ShareURL(saved, s.serverHost(r))
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var spec protocol.Spec
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	spec.ID = id
	saved, err := s.core.SaveNode(&spec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	saved.ShareURL = protocol.ShareURL(saved, s.serverHost(r))
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.core.DeleteNode(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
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
