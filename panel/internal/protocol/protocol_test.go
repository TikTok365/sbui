package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

var expectedProtocolOrder = []struct {
	id    string
	label string
}{
	{ProtoTUIC, "TUIC"},
	{ProtoTrojan, "Trojan"},
	{ProtoHysteria2, "Hysteria2"},
	{ProtoVMessWS, "VMess-WS"},
	{ProtoVMessTCP, "VMess-TCP"},
	{ProtoVMessHTTP, "VMess-HTTP"},
	{ProtoVMessQUIC, "VMess-QUIC"},
	{ProtoShadowsocks, "Shadowsocks"},
	{ProtoVMessH2TLS, "VMess-H2-TLS"},
	{ProtoVMessWSTLS, "VMess-WS-TLS"},
	{ProtoVLESSH2TLS, "VLESS-H2-TLS"},
	{ProtoVLESSWSTLS, "VLESS-WS-TLS"},
	{ProtoTrojanH2TLS, "Trojan-H2-TLS"},
	{ProtoTrojanWSTLS, "Trojan-WS-TLS"},
	{ProtoVMessHTTPUpgradeTLS, "VMess-HTTPUpgrade-TLS"},
	{ProtoVLESSHTTPUpgradeTLS, "VLESS-HTTPUpgrade-TLS"},
	{ProtoTrojanHTTPUpgradeTLS, "Trojan-HTTPUpgrade-TLS"},
	{ProtoVLESSReality, "VLESS-REALITY"},
	{ProtoVLESSHTTP2Reality, "VLESS-HTTP2-REALITY"},
	{ProtoSocks, "Socks"},
}

func TestListSupported20PureLabels(t *testing.T) {
	got := ListSupported()
	if len(got) != 20 {
		t.Fatalf("expected 20 protocols, got %d", len(got))
	}
	for i, want := range expectedProtocolOrder {
		if got[i]["id"] != want.id || got[i]["label"] != want.label {
			t.Fatalf("index %d: got %+v, want id=%q label=%q", i, got[i], want.id, want.label)
		}
		if strings.ContainsAny(got[i]["label"], "()") {
			t.Fatalf("label %q must not contain parentheses", got[i]["label"])
		}
	}
}

func TestRoundTripAll20Protocols(t *testing.T) {
	cases := []*Spec{
		{Protocol: ProtoTUIC, Port: 10001, SNI: "www.bing.com"},
		{Protocol: ProtoTrojan, Port: 10002, SNI: "www.bing.com"},
		{Protocol: ProtoHysteria2, Port: 10003, SNI: "www.bing.com"},
		{Protocol: ProtoVMessWS, Port: 10004, Host: "ws.example.com", Path: "/vws"},
		{Protocol: ProtoVMessTCP, Port: 10005},
		{Protocol: ProtoVMessHTTP, Port: 10006, Host: "h.example.com", Path: "/vh"},
		{Protocol: ProtoVMessQUIC, Port: 10007},
		{Protocol: ProtoShadowsocks, Port: 10008, Method: "2022-blake3-aes-256-gcm"},
		{Protocol: ProtoVMessH2TLS, Port: 10009, Host: "vh2.example.com", Path: "/vh2"},
		{Protocol: ProtoVMessWSTLS, Port: 10010, Host: "vws.example.com", Path: "/vwstls"},
		{Protocol: ProtoVLESSH2TLS, Port: 10011, Host: "vlh2.example.com", Path: "/vlh2"},
		{Protocol: ProtoVLESSWSTLS, Port: 10012, Host: "vlws.example.com", Path: "/vlws"},
		{Protocol: ProtoTrojanH2TLS, Port: 10013, Host: "th2.example.com", Path: "/th2"},
		{Protocol: ProtoTrojanWSTLS, Port: 10014, Host: "tws.example.com", Path: "/tws"},
		{Protocol: ProtoVMessHTTPUpgradeTLS, Port: 10015, Host: "vhu.example.com", Path: "/vhu"},
		{Protocol: ProtoVLESSHTTPUpgradeTLS, Port: 10016, Host: "vlhu.example.com", Path: "/vlhu"},
		{Protocol: ProtoTrojanHTTPUpgradeTLS, Port: 10017, Host: "thu.example.com", Path: "/thu"},
		{Protocol: ProtoVLESSReality, Port: 10018, SNI: "www.cloudflare.com"},
		{Protocol: ProtoVLESSHTTP2Reality, Port: 10019, SNI: "www.cloudflare.com"},
		{Protocol: ProtoSocks, Port: 10020, Username: "u1", Password: "p1"},
	}
	if len(cases) != 20 {
		t.Fatalf("test cases count mismatch: %d", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.Protocol, func(t *testing.T) {
			if err := FillDefaults(tc, "/etc/sing-box/tls/self.crt", "/etc/sing-box/tls/self.key"); err != nil {
				t.Fatalf("FillDefaults: %v", err)
			}
			// Default listen must be IPv4 0.0.0.0
			if tc.Listen != "0.0.0.0" {
				t.Fatalf("expected default listen 0.0.0.0, got %q", tc.Listen)
			}
			raw, err := BuildInboundJSON(tc)
			if err != nil {
				t.Fatalf("BuildInboundJSON: %v", err)
			}

			// Verify NO legacy inbound "sniff" field; sniff uses route.rules action
			var doc struct {
				Inbounds []map[string]any `json:"inbounds"`
				Route    struct {
					Rules []map[string]any `json:"rules"`
				} `json:"route"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("unmarshal generated JSON: %v", err)
			}
			if len(doc.Inbounds) != 1 {
				t.Fatalf("expected 1 inbound, got %d", len(doc.Inbounds))
			}
			ib := doc.Inbounds[0]
			if _, hasLegacySniff := ib["sniff"]; hasLegacySniff {
				t.Fatalf("legacy inbound.sniff must not be emitted: %s", string(raw))
			}
			if len(doc.Route.Rules) == 0 || doc.Route.Rules[0]["action"] != "sniff" {
				t.Fatalf("expected route.rules sniff action: %s", string(raw))
			}

			// Verify transport field structure
			if tc.Protocol == ProtoVMessTCP || tc.Protocol == ProtoTrojan || tc.Protocol == ProtoSocks {
				if _, hasTrans := ib["transport"]; hasTrans {
					t.Fatalf("%s must not emit transport field: %s", tc.Protocol, string(raw))
				}
			}
			if tc.Network == "http" {
				tr, ok := ib["transport"].(map[string]any)
				if !ok || tr["type"] != "http" {
					t.Fatalf("expected http transport for %s: %s", tc.Protocol, string(raw))
				}
				if tc.Host != "" {
					if hosts, ok := tr["host"].([]any); !ok || len(hosts) == 0 || hosts[0] != tc.Host {
						t.Fatalf("expected http transport.host []string for %s: %s", tc.Protocol, string(raw))
					}
				}
			}
			if tc.Network == "httpupgrade" {
				tr, ok := ib["transport"].(map[string]any)
				if !ok || tr["type"] != "httpupgrade" || tr["host"] != tc.Host {
					t.Fatalf("expected httpupgrade transport with string host for %s: %s", tc.Protocol, string(raw))
				}
			}

			// Parse round-trip
			parsed, err := ParseInboundJSON(tc.ID, raw)
			if err != nil {
				t.Fatalf("ParseInboundJSON: %v", err)
			}
			if parsed.Protocol != tc.Protocol {
				t.Fatalf("protocol mismatch: got %q want %q", parsed.Protocol, tc.Protocol)
			}
			if parsed.Port != tc.Port {
				t.Fatalf("port mismatch: got %d want %d", parsed.Port, tc.Port)
			}
			if parsed.Listen != "0.0.0.0" {
				t.Fatalf("parsed listen mismatch: got %q want 0.0.0.0", parsed.Listen)
			}
			if parsed.Sniff == nil || !*parsed.Sniff {
				t.Fatalf("parsed sniff expected true, got %v", parsed.Sniff)
			}

			// Non-TLS VMess defaults TLS off
			if tc.Protocol == ProtoVMessWS || tc.Protocol == ProtoVMessTCP || tc.Protocol == ProtoVMessHTTP || tc.Protocol == ProtoVMessQUIC {
				if parsed.TLS {
					t.Fatalf("%s should default to TLS=false", tc.Protocol)
				}
			}
			// Direct Trojan defaults TLS on
			if tc.Protocol == ProtoTrojan && !parsed.TLS {
				t.Fatalf("Trojan should default to TLS=true")
			}

			// Share URL check (IPv4)
			url := ShareURL(parsed, "203.0.113.10")
			if url == "" || !strings.Contains(url, "://") {
				t.Fatalf("invalid share URL: %q", url)
			}
			if tc.Protocol == ProtoVLESSReality || tc.Protocol == ProtoVLESSHTTP2Reality {
				if parsed.PublicKey == "" || parsed.PublicKey != tc.PublicKey {
					t.Fatalf("reality public key mismatch: got %q want %q", parsed.PublicKey, tc.PublicKey)
				}
				if !strings.Contains(url, "pbk="+tc.PublicKey) {
					t.Fatalf("share url missing pbk: %s", url)
				}
			}
			if tc.Protocol == ProtoSocks {
				if parsed.Username != "u1" || parsed.Password != "p1" {
					t.Fatalf("socks auth mismatch: %+v", parsed)
				}
			}
		})
	}
}

func TestExtendedFieldsAndExplicitListen(t *testing.T) {
	sniffFalse := false

	// Anonymous Socks (no username/password)
	anonSocks := &Spec{Protocol: ProtoSocks, Port: 1080}
	if err := FillDefaults(anonSocks, "", ""); err != nil {
		t.Fatalf("FillDefaults socks: %v", err)
	}
	sr, err := BuildInboundJSON(anonSocks)
	if err != nil {
		t.Fatalf("BuildInboundJSON socks: %v", err)
	}
	sp, err := ParseInboundJSON(anonSocks.ID, sr)
	if err != nil {
		t.Fatalf("ParseInboundJSON socks: %v", err)
	}
	if sp.Protocol != ProtoSocks || sp.Username != "" || sp.Password != "" {
		t.Fatalf("anon socks mismatch: %+v", sp)
	}
	if u := ShareURL(sp, "203.0.113.10"); !strings.HasPrefix(u, "socks://203.0.113.10:1080#") {
		t.Fatalf("unexpected anon socks share url: %s", u)
	}

	// Explicit IPv6 listen preserved
	ipv6Node := &Spec{
		Protocol: ProtoVLESSReality,
		Port:     4431,
		Listen:   "::",
		Sniff:    &sniffFalse,
		SNI:      "www.microsoft.com",
		Fingerprint: "firefox",
	}
	if err := FillDefaults(ipv6Node, "", ""); err != nil {
		t.Fatalf("FillDefaults ipv6: %v", err)
	}
	if ipv6Node.Listen != "::" {
		t.Fatalf("expected explicit :: preserved, got %q", ipv6Node.Listen)
	}
	raw, _ := BuildInboundJSON(ipv6Node)
	if strings.Contains(string(raw), `"fingerprint"`) {
		t.Fatalf("fingerprint must not be written into sing-box inbound JSON")
	}
	parsed, err := ParseInboundJSON(ipv6Node.ID, raw)
	if err != nil {
		t.Fatalf("ParseInboundJSON ipv6: %v", err)
	}
	if parsed.Listen != "::" || parsed.Sniff == nil || *parsed.Sniff != false {
		t.Fatalf("listen/sniff mismatch: listen=%q sniff=%v", parsed.Listen, parsed.Sniff)
	}

	// SS2022 password length check
	p128 := GenerateSSPassword("2022-blake3-aes-128-gcm")
	p256 := GenerateSSPassword("2022-blake3-aes-256-gcm")
	if len(p128) != 24 || len(p256) != 44 {
		t.Fatalf("unexpected ss2022 base64 lengths: 128=%d 256=%d", len(p128), len(p256))
	}
}
