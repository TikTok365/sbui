package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Supported protocol identifiers.
const (
	ProtoVLESSReality        = "vless-reality"
	ProtoHysteria2           = "hysteria2"
	ProtoTUIC                = "tuic"
	ProtoAnyTLS              = "anytls"
	ProtoShadowsocks         = "shadowsocks"
	ProtoVMessWSTLS          = "vmess-ws-tls"
	ProtoVLESSWSTLS          = "vless-ws-tls"
	ProtoTrojanWSTLS         = "trojan-ws-tls"
	ProtoVMessHTTPUpgradeTLS = "vmess-httpupgrade-tls"
	ProtoVLESSHTTPUpgradeTLS = "vless-httpupgrade-tls"
	ProtoVMessH2TLS          = "vmess-h2-tls"
	ProtoVLESSH2TLS          = "vless-h2-tls"
	ProtoTrojanH2TLS         = "trojan-h2-tls"
)

// Spec defines a single node configuration (one node = one /etc/sing-box/conf/*.json file).
type Spec struct {
	ID         string `json:"id"`       // Filename without path, e.g. "vless-reality-4430.json"
	Protocol   string `json:"protocol"` // e.g. "vless-reality", "hysteria2", ...
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	Port       int    `json:"port"`
	UUID       string `json:"uuid,omitempty"`
	Password   string `json:"password,omitempty"`
	Method     string `json:"method,omitempty"`
	Flow       string `json:"flow,omitempty"`
	SNI        string `json:"sni,omitempty"`
	Host       string `json:"host,omitempty"`
	Path       string `json:"path,omitempty"`
	Network    string `json:"network,omitempty"` // tcp, ws, httpupgrade, http
	TLS        bool   `json:"tls"`
	Insecure   bool   `json:"insecure,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	PublicKey  string `json:"public_key,omitempty"`
	ShortID    string `json:"short_id,omitempty"`
	CertPath   string `json:"cert_path,omitempty"`
	KeyPath         string `json:"key_path,omitempty"`
	ShareURL        string `json:"share_url,omitempty"`
	Enabled         bool   `json:"enabled"`
	Upload          int64  `json:"upload"`
	Download        int64  `json:"download"`
	Total           int64  `json:"total"`
	QuotaBytes      int64  `json:"quota_bytes"`
	ExpireAt        int64  `json:"expire_at,omitempty"`
	ResetDay        int    `json:"reset_day,omitempty"`
	DisabledByQuota bool   `json:"disabled_by_quota"`
}

// ListSupported returns metadata for all supported protocols.
func ListSupported() []map[string]string {
	return []map[string]string{
		{"id": ProtoVLESSReality, "label": "VLESS-REALITY", "group": "Direct TLS"},
		{"id": ProtoHysteria2, "label": "Hysteria2", "group": "QUIC / UDP"},
		{"id": ProtoTUIC, "label": "TUIC v5", "group": "QUIC / UDP"},
		{"id": ProtoAnyTLS, "label": "AnyTLS", "group": "Direct TLS"},
		{"id": ProtoShadowsocks, "label": "Shadowsocks 2022", "group": "TCP / UDP"},
		{"id": ProtoVLESSWSTLS, "label": "VLESS-WS-TLS", "group": "CDN / Proxy"},
		{"id": ProtoVMessWSTLS, "label": "VMess-WS-TLS", "group": "CDN / Proxy"},
		{"id": ProtoTrojanWSTLS, "label": "Trojan-WS-TLS", "group": "CDN / Proxy"},
		{"id": ProtoVLESSHTTPUpgradeTLS, "label": "VLESS-HTTPUpgrade-TLS", "group": "CDN / Proxy"},
		{"id": ProtoVMessHTTPUpgradeTLS, "label": "VMess-HTTPUpgrade-TLS", "group": "CDN / Proxy"},
		{"id": ProtoVLESSH2TLS, "label": "VLESS-H2-TLS", "group": "CDN / Proxy"},
		{"id": ProtoVMessH2TLS, "label": "VMess-H2-TLS", "group": "CDN / Proxy"},
		{"id": ProtoTrojanH2TLS, "label": "Trojan-H2-TLS", "group": "CDN / Proxy"},
	}
}

var safeIDRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// FillDefaults fills auto-generated fields (UUID, keys, shortID, tag, ID) when omitted.
func FillDefaults(s *Spec, defaultCert, defaultKey string) error {
	s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
	if s.Protocol == "" {
		return fmt.Errorf("protocol is required")
	}
	if s.Port <= 0 || s.Port > 65535 {
		return fmt.Errorf("invalid port: %d", s.Port)
	}
	if s.Listen == "" {
		if strings.HasSuffix(s.Protocol, "-tls") {
			s.Listen = "127.0.0.1"
		} else {
			s.Listen = "::"
		}
	}

	switch s.Protocol {
	case ProtoVLESSReality:
		if s.UUID == "" {
			s.UUID = NewUUID()
		}
		if s.Flow == "" {
			s.Flow = "xtls-rprx-vision"
		}
		if s.SNI == "" {
			s.SNI = "www.cloudflare.com"
		}
		if s.PrivateKey == "" {
			priv, pub, err := GenerateRealityKeypair()
			if err != nil {
				return err
			}
			s.PrivateKey = priv
			s.PublicKey = pub
		} else if s.PublicKey == "" {
			if pub, err := DeriveRealityPublicKey(s.PrivateKey); err == nil {
				s.PublicKey = pub
			}
		}
		if s.ShortID == "" {
			s.ShortID = RandomHex(8)
		}
		s.Network = "tcp"
		s.TLS = true
	case ProtoHysteria2:
		if s.Password == "" {
			s.Password = NewUUID()
		}
		if s.SNI == "" {
			s.SNI = "www.bing.com"
		}
		if s.CertPath == "" {
			s.CertPath = defaultCert
		}
		if s.KeyPath == "" {
			s.KeyPath = defaultKey
		}
		s.TLS = true
		s.Insecure = true
	case ProtoTUIC:
		if s.UUID == "" {
			s.UUID = NewUUID()
		}
		if s.Password == "" {
			s.Password = RandomHex(12)
		}
		if s.SNI == "" {
			s.SNI = "www.bing.com"
		}
		if s.CertPath == "" {
			s.CertPath = defaultCert
		}
		if s.KeyPath == "" {
			s.KeyPath = defaultKey
		}
		s.TLS = true
		s.Insecure = true
	case ProtoAnyTLS:
		if s.Password == "" {
			s.Password = NewUUID()
		}
		if s.SNI == "" {
			s.SNI = "www.bing.com"
		}
		if s.CertPath == "" {
			s.CertPath = defaultCert
		}
		if s.KeyPath == "" {
			s.KeyPath = defaultKey
		}
		s.TLS = true
		s.Insecure = true
	case ProtoShadowsocks:
		if s.Method == "" {
			s.Method = "2022-blake3-aes-256-gcm"
		}
		if s.Password == "" {
			n := 32
			if strings.Contains(s.Method, "128") {
				n = 16
			}
			s.Password = RandomBase64(n)
		}
		s.Network = "tcp"
		s.TLS = false
	case ProtoVMessWSTLS, ProtoVLESSWSTLS, ProtoTrojanWSTLS,
		ProtoVMessHTTPUpgradeTLS, ProtoVLESSHTTPUpgradeTLS,
		ProtoVMessH2TLS, ProtoVLESSH2TLS, ProtoTrojanH2TLS:
		if strings.HasPrefix(s.Protocol, "trojan-") {
			if s.Password == "" {
				s.Password = NewUUID()
			}
		} else {
			if s.UUID == "" {
				s.UUID = NewUUID()
			}
		}
		if s.Path == "" {
			s.Path = "/" + RandomHex(6)
		} else if !strings.HasPrefix(s.Path, "/") {
			s.Path = "/" + s.Path
		}
		if s.Host == "" && s.SNI != "" {
			s.Host = s.SNI
		}
		if s.SNI == "" && s.Host != "" {
			s.SNI = s.Host
		}
		switch {
		case strings.Contains(s.Protocol, "httpupgrade"):
			s.Network = "httpupgrade"
		case strings.Contains(s.Protocol, "-h2-"):
			s.Network = "http"
		default:
			s.Network = "ws"
		}
		s.TLS = true
	default:
		return fmt.Errorf("unsupported protocol: %s", s.Protocol)
	}

	if s.Tag == "" {
		s.Tag = fmt.Sprintf("%s-%d", s.Protocol, s.Port)
	}
	if s.ID == "" {
		base := safeIDRe.ReplaceAllString(s.Tag, "-")
		s.ID = base + ".json"
	} else if !strings.HasSuffix(s.ID, ".json") {
		s.ID += ".json"
	}
	return nil
}

// BuildInboundJSON generates a sing-box conf JSON document for the given Spec.
func BuildInboundJSON(s *Spec) ([]byte, error) {
	inbound := map[string]any{
		"tag":         s.Tag,
		"listen":      s.Listen,
		"listen_port": s.Port,
	}

	switch s.Protocol {
	case ProtoVLESSReality:
		inbound["type"] = "vless"
		inbound["users"] = []map[string]any{
			{"uuid": s.UUID, "flow": s.Flow},
		}
		inbound["tls"] = map[string]any{
			"enabled":     true,
			"server_name": s.SNI,
			"reality": map[string]any{
				"enabled": true,
				"handshake": map[string]any{
					"server":      s.SNI,
					"server_port": 443,
				},
				"private_key": s.PrivateKey,
				"short_id":    []string{s.ShortID},
			},
		}
	case ProtoHysteria2:
		inbound["type"] = "hysteria2"
		inbound["users"] = []map[string]any{
			{"password": s.Password},
		}
		inbound["tls"] = map[string]any{
			"enabled":          true,
			"server_name":      s.SNI,
			"certificate_path": s.CertPath,
			"key_path":         s.KeyPath,
		}
	case ProtoTUIC:
		inbound["type"] = "tuic"
		inbound["users"] = []map[string]any{
			{"uuid": s.UUID, "password": s.Password},
		}
		inbound["congestion_control"] = "bbr"
		inbound["tls"] = map[string]any{
			"enabled":          true,
			"server_name":      s.SNI,
			"alpn":             []string{"h3"},
			"certificate_path": s.CertPath,
			"key_path":         s.KeyPath,
		}
	case ProtoAnyTLS:
		inbound["type"] = "anytls"
		inbound["users"] = []map[string]any{
			{"password": s.Password},
		}
		inbound["tls"] = map[string]any{
			"enabled":          true,
			"server_name":      s.SNI,
			"certificate_path": s.CertPath,
			"key_path":         s.KeyPath,
		}
	case ProtoShadowsocks:
		inbound["type"] = "shadowsocks"
		inbound["method"] = s.Method
		inbound["password"] = s.Password
	case ProtoVMessWSTLS, ProtoVLESSWSTLS, ProtoTrojanWSTLS,
		ProtoVMessHTTPUpgradeTLS, ProtoVLESSHTTPUpgradeTLS,
		ProtoVMessH2TLS, ProtoVLESSH2TLS, ProtoTrojanH2TLS:
		baseType := strings.SplitN(s.Protocol, "-", 2)[0]
		inbound["type"] = baseType
		if baseType == "trojan" {
			inbound["users"] = []map[string]any{{"password": s.Password}}
		} else {
			inbound["users"] = []map[string]any{{"uuid": s.UUID}}
		}
		transport := map[string]any{
			"type": s.Network,
			"path": s.Path,
		}
		if s.Host != "" && (s.Network == "ws" || s.Network == "httpupgrade") {
			transport["headers"] = map[string]string{"Host": s.Host}
		}
		inbound["transport"] = transport
	default:
		return nil, fmt.Errorf("unsupported protocol: %s", s.Protocol)
	}

	doc := map[string]any{"inbounds": []any{inbound}}
	return json.MarshalIndent(doc, "", "  ")
}

// ParseInboundJSON parses a sing-box conf/*.json file into a Spec.
func ParseInboundJSON(id string, data []byte) (*Spec, error) {
	var raw struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if len(raw.Inbounds) == 0 {
		return nil, fmt.Errorf("no inbound found in %s", id)
	}
	ib := raw.Inbounds[0]
	s := &Spec{
		ID:     id,
		Tag:    strField(ib, "tag"),
		Listen: strField(ib, "listen"),
		Port:   intField(ib, "listen_port"),
	}
	typ := strings.ToLower(strField(ib, "type"))

	users, _ := ib["users"].([]any)
	var u0 map[string]any
	if len(users) > 0 {
		u0, _ = users[0].(map[string]any)
	}

	tlsObj, _ := ib["tls"].(map[string]any)
	realityObj, _ := tlsObj["reality"].(map[string]any)
	transObj, _ := ib["transport"].(map[string]any)

	s.SNI = strField(tlsObj, "server_name")
	s.CertPath = strField(tlsObj, "certificate_path")
	s.KeyPath = strField(tlsObj, "key_path")
	s.Network = strField(transObj, "type")
	s.Path = strField(transObj, "path")
	if headers, ok := transObj["headers"].(map[string]any); ok {
		s.Host = strField(headers, "Host")
	}

	switch typ {
	case "vless":
		s.UUID = strField(u0, "uuid")
		s.Flow = strField(u0, "flow")
		if boolField(realityObj, "enabled") {
			s.Protocol = ProtoVLESSReality
			s.TLS = true
			s.PrivateKey = strField(realityObj, "private_key")
			if s.PrivateKey != "" {
				if pub, err := DeriveRealityPublicKey(s.PrivateKey); err == nil {
					s.PublicKey = pub
				}
			}
			if sids, ok := realityObj["short_id"].([]any); ok && len(sids) > 0 {
				s.ShortID, _ = sids[0].(string)
			}
			if s.Network == "" {
				s.Network = "tcp"
			}
		} else {
			s.TLS = true
			switch s.Network {
			case "httpupgrade":
				s.Protocol = ProtoVLESSHTTPUpgradeTLS
			case "http":
				s.Protocol = ProtoVLESSH2TLS
			default:
				s.Protocol = ProtoVLESSWSTLS
				s.Network = "ws"
			}
		}
	case "vmess":
		s.UUID = strField(u0, "uuid")
		s.TLS = true
		switch s.Network {
		case "httpupgrade":
			s.Protocol = ProtoVMessHTTPUpgradeTLS
		case "http":
			s.Protocol = ProtoVMessH2TLS
		default:
			s.Protocol = ProtoVMessWSTLS
			s.Network = "ws"
		}
	case "trojan":
		s.Password = strField(u0, "password")
		s.TLS = true
		if s.Network == "http" {
			s.Protocol = ProtoTrojanH2TLS
		} else {
			s.Protocol = ProtoTrojanWSTLS
			s.Network = "ws"
		}
	case "hysteria2":
		s.Protocol = ProtoHysteria2
		s.Password = strField(u0, "password")
		s.TLS = true
		s.Insecure = true
	case "tuic":
		s.Protocol = ProtoTUIC
		s.UUID = strField(u0, "uuid")
		s.Password = strField(u0, "password")
		s.TLS = true
		s.Insecure = true
	case "anytls":
		s.Protocol = ProtoAnyTLS
		s.Password = strField(u0, "password")
		s.TLS = true
		s.Insecure = true
	case "shadowsocks":
		s.Protocol = ProtoShadowsocks
		s.Method = strField(ib, "method")
		s.Password = strField(ib, "password")
		s.Network = "tcp"
	default:
		s.Protocol = typ
	}
	return s, nil
}

// ShareURL generates a client share URI using serverHost as the address fallback.
func ShareURL(s *Spec, serverHost string) string {
	addr := serverHost
	if s.Host != "" && strings.HasSuffix(s.Protocol, "-tls") {
		addr = s.Host
	}
	if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
		addr = "[" + addr + "]"
	}
	tagEnc := url.PathEscape(s.Tag)

	switch s.Protocol {
	case ProtoVLESSReality:
		q := url.Values{}
		q.Set("encryption", "none")
		if s.Flow != "" {
			q.Set("flow", s.Flow)
		}
		q.Set("security", "reality")
		q.Set("sni", s.SNI)
		q.Set("fp", "chrome")
		if s.PublicKey != "" {
			q.Set("pbk", s.PublicKey)
		}
		if s.ShortID != "" {
			q.Set("sid", s.ShortID)
		}
		q.Set("type", "tcp")
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", s.UUID, addr, s.Port, q.Encode(), tagEnc)

	case ProtoHysteria2:
		q := url.Values{}
		q.Set("insecure", "1")
		if s.SNI != "" {
			q.Set("sni", s.SNI)
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), tagEnc)

	case ProtoTUIC:
		q := url.Values{}
		q.Set("congestion_control", "bbr")
		q.Set("alpn", "h3")
		q.Set("allow_insecure", "1")
		if s.SNI != "" {
			q.Set("sni", s.SNI)
		}
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s", s.UUID, url.QueryEscape(s.Password), addr, s.Port, q.Encode(), tagEnc)

	case ProtoAnyTLS:
		q := url.Values{}
		q.Set("insecure", "1")
		if s.SNI != "" {
			q.Set("sni", s.SNI)
		}
		return fmt.Sprintf("anytls://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), tagEnc)

	case ProtoShadowsocks:
		cred := base64.RawURLEncoding.EncodeToString([]byte(s.Method + ":" + s.Password))
		return fmt.Sprintf("ss://%s@%s:%d#%s", cred, addr, s.Port, tagEnc)

	case ProtoVMessWSTLS, ProtoVMessHTTPUpgradeTLS, ProtoVMessH2TLS:
		netType := s.Network
		if netType == "http" {
			netType = "h2"
		}
		payload := map[string]string{
			"v":    "2",
			"ps":   s.Tag,
			"add":  addr,
			"port": "443",
			"id":   s.UUID,
			"aid":  "0",
			"net":  netType,
			"type": "none",
			"host": s.Host,
			"path": s.Path,
			"tls":  "tls",
			"sni":  s.SNI,
		}
		b, _ := json.Marshal(payload)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)

	case ProtoVLESSWSTLS, ProtoVLESSHTTPUpgradeTLS, ProtoVLESSH2TLS:
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("security", "tls")
		q.Set("sni", s.SNI)
		q.Set("type", s.Network)
		if s.Host != "" {
			q.Set("host", s.Host)
		}
		if s.Path != "" {
			q.Set("path", s.Path)
		}
		return fmt.Sprintf("vless://%s@%s:443?%s#%s", s.UUID, addr, q.Encode(), tagEnc)

	case ProtoTrojanWSTLS, ProtoTrojanH2TLS:
		q := url.Values{}
		q.Set("security", "tls")
		q.Set("sni", s.SNI)
		q.Set("type", s.Network)
		if s.Host != "" {
			q.Set("host", s.Host)
		}
		if s.Path != "" {
			q.Set("path", s.Path)
		}
		return fmt.Sprintf("trojan://%s@%s:443?%s#%s", url.QueryEscape(s.Password), addr, q.Encode(), tagEnc)
	default:
		return ""
	}
}

// GenerateRealityKeypair produces an X25519 keypair in base64 raw URL encoding (sing-box format).
func GenerateRealityKeypair() (privateKey, publicKey string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv[:]), base64.RawURLEncoding.EncodeToString(pub), nil
}

// DeriveRealityPublicKey computes the X25519 public key from a base64 raw URL private key.
func DeriveRealityPublicKey(privateKey string) (string, error) {
	priv, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(privateKey))
	if err != nil || len(priv) != 32 {
		return "", fmt.Errorf("invalid private key")
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(pub), nil
}

// NewUUID returns a random UUIDv4.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// RandomHex returns hex-encoded random bytes.
func RandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// RandomBase64 returns standard base64-encoded random bytes.
func RandomBase64(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return false
}

func intField(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}
