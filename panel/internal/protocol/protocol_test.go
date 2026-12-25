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

func TestExtendedFieldsRoundTrip(t *testing.T) {
	sniffFalse := false
	tlsOff := false

	// VLESS-REALITY with custom listen, sniff=false, handshake, short_id, flow, fingerprint
	reality := &Spec{
		Protocol:        ProtoVLESSReality,
		Port:            4431,
		Listen:          "0.0.0.0",
		Sniff:           &sniffFalse,
		SNI:             "www.microsoft.com",
		HandshakeServer: "www.apple.com",
		HandshakePort:   8443,
		ShortID:         "a1b2c3d4",
		Flow:            "xtls-rprx-vision",
		Fingerprint:     "firefox",
	}
	if err := FillDefaults(reality, "", ""); err != nil {
		t.Fatalf("FillDefaults reality: %v", err)
	}
	raw, err := BuildInboundJSON(reality)
	if err != nil {
		t.Fatalf("BuildInboundJSON reality: %v", err)
	}
	parsed, err := ParseInboundJSON(reality.ID, raw)
	if err != nil {
		t.Fatalf("ParseInboundJSON reality: %v", err)
	}
	if parsed.Listen != "0.0.0.0" {
		t.Fatalf("listen mismatch: %q", parsed.Listen)
	}
	if parsed.Sniff == nil || *parsed.Sniff != false {
		t.Fatalf("sniff expected false, got %v", parsed.Sniff)
	}
	if parsed.HandshakeServer != "www.apple.com" || parsed.HandshakePort != 8443 {
		t.Fatalf("handshake mismatch: %q:%d", parsed.HandshakeServer, parsed.HandshakePort)
	}
	if parsed.ShortID != "a1b2c3d4" || parsed.Flow != "xtls-rprx-vision" {
		t.Fatalf("short_id/flow mismatch: %q / %q", parsed.ShortID, parsed.Flow)
	}
	// Fingerprint is client-only and should not be in sing-box JSON.
	if strings.Contains(string(raw), `"fingerprint"`) {
		t.Fatalf("fingerprint must not be written into sing-box inbound JSON")
	}
	realityShare := ShareURL(reality, "1.2.3.4")
	if !strings.Contains(realityShare, "fp=firefox") {
		t.Fatalf("share url missing fp=firefox: %s", realityShare)
	}

	// Hysteria2 with up_mbps, down_mbps, alpn
	hy2 := &Spec{
		Protocol: ProtoHysteria2,
		Port:     8445,
		UpMbps:   50,
		DownMbps: 200,
		ALPN:     []string{"h3"},
	}
	if err := FillDefaults(hy2, "/tmp/c.crt", "/tmp/k.key"); err != nil {
		t.Fatalf("FillDefaults hy2: %v", err)
	}
	hy2Raw, _ := BuildInboundJSON(hy2)
	hy2Parsed, err := ParseInboundJSON(hy2.ID, hy2Raw)
	if err != nil {
		t.Fatalf("ParseInboundJSON hy2: %v", err)
	}
	if hy2Parsed.UpMbps != 50 || hy2Parsed.DownMbps != 200 || len(hy2Parsed.ALPN) != 1 || hy2Parsed.ALPN[0] != "h3" {
		t.Fatalf("hy2 fields mismatch: %+v", hy2Parsed)
	}

	// TUIC with cubic & custom ALPN
	tuic := &Spec{
		Protocol:          ProtoTUIC,
		Port:              9445,
		CongestionControl: "cubic",
		ALPN:              []string{"h3", "spdy/3.1"},
	}
	if err := FillDefaults(tuic, "/tmp/c.crt", "/tmp/k.key"); err != nil {
		t.Fatalf("FillDefaults tuic: %v", err)
	}
	tuicRaw, _ := BuildInboundJSON(tuic)
	tuicParsed, err := ParseInboundJSON(tuic.ID, tuicRaw)
	if err != nil {
		t.Fatalf("ParseInboundJSON tuic: %v", err)
	}
	if tuicParsed.CongestionControl != "cubic" || len(tuicParsed.ALPN) != 2 {
		t.Fatalf("tuic fields mismatch: %+v", tuicParsed)
	}

	// VMess with alter_id and tls_enabled=false
	vm := &Spec{
		Protocol:   ProtoVMessWSTLS,
		Port:       20010,
		AlterID:    2,
		Network:    "ws",
		Path:       "/v",
		TLSEnabled: &tlsOff,
	}
	if err := FillDefaults(vm, "", ""); err != nil {
		t.Fatalf("FillDefaults vm: %v", err)
	}
	vmRaw, _ := BuildInboundJSON(vm)
	vmParsed, err := ParseInboundJSON(vm.ID, vmRaw)
	if err != nil {
		t.Fatalf("ParseInboundJSON vm: %v", err)
	}
	if vmParsed.AlterID != 2 || vmParsed.TLS || vmParsed.TLSEnabled == nil || *vmParsed.TLSEnabled {
		t.Fatalf("vmess fields mismatch: %+v", vmParsed)
	}

	// SS2022 password length check
	p128 := GenerateSSPassword("2022-blake3-aes-128-gcm")
	p256 := GenerateSSPassword("2022-blake3-aes-256-gcm")
	if len(p128) != 24 || len(p256) != 44 {
		t.Fatalf("unexpected ss2022 base64 lengths: 128=%d 256=%d", len(p128), len(p256))
	}
}
