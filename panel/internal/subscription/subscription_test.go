package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"sbui/panel/internal/protocol"
)

func TestSubscriptionFormatsAll20Protocols(t *testing.T) {
	protos := protocol.ListSupported()
	if len(protos) != 20 {
		t.Fatalf("expected 20 protocols, got %d", len(protos))
	}

	var nodes []*protocol.Spec
	for i, p := range protos {
		n := &protocol.Spec{
			Protocol: p["id"],
			Port:     20000 + i,
		}
		if p["id"] == protocol.ProtoSocks {
			n.Username = "alice"
			n.Password = "bob"
		}
		if strings.Contains(p["id"], "-ws") || strings.Contains(p["id"], "-h2") ||
			strings.Contains(p["id"], "httpupgrade") || p["id"] == protocol.ProtoVMessHTTP {
			n.Host = "cdn.example.com"
			n.Path = "/p"
		}
		if err := protocol.FillDefaults(n, "/tmp/c.crt", "/tmp/c.key"); err != nil {
			t.Fatalf("FillDefaults %s: %v", p["id"], err)
		}
		nodes = append(nodes, n)
	}

	const ipv4 = "203.0.113.10"

	// Base64 URI list
	b64 := FormatURIList(nodes, ipv4)
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("invalid base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 20 {
		t.Fatalf("expected 20 URIs, got %d: %s", len(lines), string(raw))
	}
	// Verify IPv4 appears on direct nodes
	if !strings.Contains(lines[0], ipv4) {
		t.Fatalf("expected IPv4 %s in first URI: %s", ipv4, lines[0])
	}

	// sing-box JSON
	sbJSON, err := FormatSingBoxJSON(nodes, ipv4)
	if err != nil {
		t.Fatalf("FormatSingBoxJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sbJSON, &doc); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	obs, ok := doc["outbounds"].([]any)
	// selector + urltest + 20 nodes + direct = 23
	if !ok || len(obs) != 23 {
		t.Fatalf("expected 23 outbounds (selector + urltest + 20 nodes + direct), got %d", len(obs))
	}

	// Clash YAML
	yml := FormatClashYAML(nodes, ipv4)
	for _, want := range []string{"proxies:", "proxy-groups:", "type: vless", "type: vmess", "type: trojan", "type: hysteria2", "type: tuic", "type: ss", "type: socks5", "reality-opts:", "h2-opts:"} {
		if !strings.Contains(yml, want) {
			t.Fatalf("clash yaml missing %q:\n%s", want, yml)
		}
	}
}
