package protocol

import (
	"strings"
	"testing"
)

func TestRoundTripProtocols(t *testing.T) {
	cases := []*Spec{
		{Protocol: ProtoVLESSReality, Port: 4430, SNI: "www.cloudflare.com"},
		{Protocol: ProtoHysteria2, Port: 8443, SNI: "www.bing.com"},
		{Protocol: ProtoTUIC, Port: 9443, SNI: "www.bing.com"},
		{Protocol: ProtoAnyTLS, Port: 10443, SNI: "www.bing.com"},
		{Protocol: ProtoShadowsocks, Port: 11443, Method: "2022-blake3-aes-256-gcm"},
		{Protocol: ProtoVLESSWSTLS, Port: 20001, Host: "example.com", Path: "/ws"},
		{Protocol: ProtoVMessHTTPUpgradeTLS, Port: 20002, Host: "example.com", Path: "/hu"},
		{Protocol: ProtoTrojanH2TLS, Port: 20003, Host: "example.com", Path: "/h2"},
	}

	for _, tc := range cases {
		t.Run(tc.Protocol, func(t *testing.T) {
			if err := FillDefaults(tc, "/etc/sing-box/tls/self.crt", "/etc/sing-box/tls/self.key"); err != nil {
				t.Fatalf("FillDefaults: %v", err)
			}
			raw, err := BuildInboundJSON(tc)
			if err != nil {
				t.Fatalf("BuildInboundJSON: %v", err)
			}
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
			url := ShareURL(parsed, "1.2.3.4")
			if url == "" || !strings.Contains(url, "://") {
				t.Fatalf("invalid share URL: %q", url)
			}
			if tc.Protocol == ProtoVLESSReality {
				if parsed.PublicKey == "" || parsed.PublicKey != tc.PublicKey {
					t.Fatalf("reality public key mismatch: got %q want %q", parsed.PublicKey, tc.PublicKey)
				}
				if !strings.Contains(url, "pbk="+tc.PublicKey) {
					t.Fatalf("share url missing pbk: %s", url)
				}
			}
		})
	}
}
