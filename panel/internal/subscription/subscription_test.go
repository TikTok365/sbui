package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"sbui/panel/internal/protocol"
)

func TestSubscriptionFormats(t *testing.T) {
	n1 := &protocol.Spec{Protocol: protocol.ProtoVLESSReality, Port: 4430, SNI: "www.cloudflare.com"}
	n2 := &protocol.Spec{Protocol: protocol.ProtoHysteria2, Port: 8443, SNI: "www.bing.com"}
	n3 := &protocol.Spec{Protocol: protocol.ProtoShadowsocks, Port: 11443, Method: "2022-blake3-aes-128-gcm"}
	for _, n := range []*protocol.Spec{n1, n2, n3} {
		if err := protocol.FillDefaults(n, "/tmp/c.crt", "/tmp/c.key"); err != nil {
			t.Fatalf("FillDefaults: %v", err)
		}
	}
	nodes := []*protocol.Spec{n1, n2, n3}

	// Base64 URI list
	b64 := FormatURIList(nodes, "203.0.113.10")
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("invalid base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 URIs, got %d: %s", len(lines), string(raw))
	}

	// sing-box JSON
	sbJSON, err := FormatSingBoxJSON(nodes, "203.0.113.10")
	if err != nil {
		t.Fatalf("FormatSingBoxJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sbJSON, &doc); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	obs, ok := doc["outbounds"].([]any)
	if !ok || len(obs) < 5 {
		t.Fatalf("expected selector + urltest + 3 nodes + direct, got %d", len(obs))
	}

	// Clash YAML
	yml := FormatClashYAML(nodes, "203.0.113.10")
	for _, want := range []string{"proxies:", "proxy-groups:", "type: vless", "type: hysteria2", "type: ss", "reality-opts:"} {
		if !strings.Contains(yml, want) {
			t.Fatalf("clash yaml missing %q:\n%s", want, yml)
		}
	}
}
