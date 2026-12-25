package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"sbui/panel/internal/protocol"
)

// FormatURIList returns a base64-encoded newline-delimited list of share URIs.
func FormatURIList(nodes []*protocol.Spec, serverHost string) string {
	var uris []string
	for _, n := range nodes {
		if u := protocol.ShareURL(n, serverHost); u != "" {
			uris = append(uris, u)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(uris, "\n")))
}

// FormatSingBoxJSON generates a ready-to-use sing-box client configuration JSON.
func FormatSingBoxJSON(nodes []*protocol.Spec, serverHost string) ([]byte, error) {
	var outbounds []map[string]any
	var tags []string

	for _, n := range nodes {
		ob := buildSingBoxOutbound(n, serverHost)
		if ob == nil {
			continue
		}
		outbounds = append(outbounds, ob)
		tags = append(tags, n.Tag)
	}

	selector := map[string]any{
		"type":      "selector",
		"tag":       "proxy",
		"outbounds": append([]string{"auto"}, append(tags, "direct")...),
	}
	urltest := map[string]any{
		"type":      "urltest",
		"tag":       "auto",
		"outbounds": tags,
		"url":       "https://www.gstatic.com/generate_204",
		"interval":  "3m",
	}

	all := []map[string]any{selector}
	if len(tags) > 0 {
		all = append(all, urltest)
	}
	all = append(all, outbounds...)
	all = append(all, map[string]any{"type": "direct", "tag": "direct"})

	doc := map[string]any{
		"log": map[string]any{"level": "info"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"tag": "remote", "type": "https", "server": "1.1.1.1", "detour": "proxy"},
				{"tag": "local", "type": "local"},
			},
		},
		"inbounds": []map[string]any{
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
		},
		"outbounds": all,
		"route": map[string]any{
			"final":                   "proxy",
			"default_domain_resolver": "local",
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func buildSingBoxOutbound(n *protocol.Spec, serverHost string) map[string]any {
	addr := serverHost
	port := n.Port
	if n.Host != "" && strings.HasSuffix(n.Protocol, "-tls") {
		addr = n.Host
		port = 443
	}

	switch n.Protocol {
	case protocol.ProtoVLESSReality, protocol.ProtoVLESSHTTP2Reality:
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		ob := map[string]any{
			"type":        "vless",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"uuid":        n.UUID,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"utls":        map[string]any{"enabled": true, "fingerprint": fp},
				"reality": map[string]any{
					"enabled":    true,
					"public_key": n.PublicKey,
					"short_id":   n.ShortID,
				},
			},
		}
		if n.Flow != "" && n.Flow != "none" {
			ob["flow"] = n.Flow
		}
		if n.Protocol == protocol.ProtoVLESSHTTP2Reality {
			t := map[string]any{"type": "http"}
			if n.Host != "" {
				t["host"] = []string{n.Host}
			}
			if n.Path != "" {
				t["path"] = n.Path
			}
			ob["transport"] = t
		}
		return ob

	case protocol.ProtoHysteria2:
		return map[string]any{
			"type":        "hysteria2",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"password":    n.Password,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"insecure":    n.Insecure,
			},
		}

	case protocol.ProtoTUIC:
		cc := n.CongestionControl
		if cc == "" {
			cc = "bbr"
		}
		alpn := n.ALPN
		if len(alpn) == 0 {
			alpn = []string{"h3"}
		}
		return map[string]any{
			"type":               "tuic",
			"tag":                n.Tag,
			"server":             addr,
			"server_port":        port,
			"uuid":               n.UUID,
			"password":           n.Password,
			"congestion_control": cc,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"alpn":        alpn,
				"insecure":    n.Insecure,
			},
		}

	case protocol.ProtoTrojan:
		ob := map[string]any{
			"type":        "trojan",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"password":    n.Password,
		}
		if n.TLS {
			ob["tls"] = map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"insecure":    n.Insecure,
			}
		}
		return ob

	case protocol.ProtoShadowsocks:
		return map[string]any{
			"type":        "shadowsocks",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"method":      n.Method,
			"password":    n.Password,
		}

	case protocol.ProtoSocks:
		ob := map[string]any{
			"type":        "socks",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
		}
		if n.Username != "" {
			ob["username"] = n.Username
		}
		if n.Password != "" {
			ob["password"] = n.Password
		}
		return ob

	case protocol.ProtoVLESSWSTLS, protocol.ProtoVLESSHTTPUpgradeTLS, protocol.ProtoVLESSH2TLS:
		ob := map[string]any{
			"type":        "vless",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"uuid":        n.UUID,
		}
		if n.TLS {
			ob["tls"] = map[string]any{"enabled": true, "server_name": n.SNI}
		}
		if tr := buildClientTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob

	case protocol.ProtoVMessWS, protocol.ProtoVMessTCP, protocol.ProtoVMessHTTP, protocol.ProtoVMessQUIC,
		protocol.ProtoVMessWSTLS, protocol.ProtoVMessHTTPUpgradeTLS, protocol.ProtoVMessH2TLS:
		ob := map[string]any{
			"type":        "vmess",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"uuid":        n.UUID,
			"security":    "auto",
			"alter_id":    n.AlterID,
		}
		if n.TLS {
			ob["tls"] = map[string]any{"enabled": true, "server_name": n.SNI}
		}
		if tr := buildClientTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob

	case protocol.ProtoTrojanWSTLS, protocol.ProtoTrojanHTTPUpgradeTLS, protocol.ProtoTrojanH2TLS:
		ob := map[string]any{
			"type":        "trojan",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"password":    n.Password,
		}
		if n.TLS {
			ob["tls"] = map[string]any{"enabled": true, "server_name": n.SNI}
		}
		if tr := buildClientTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob

	default:
		return nil
	}
}

func buildClientTransport(n *protocol.Spec) map[string]any {
	switch n.Network {
	case "", "tcp":
		return nil
	case "quic":
		return map[string]any{"type": "quic"}
	case "http":
		t := map[string]any{"type": "http"}
		if n.Host != "" {
			t["host"] = []string{n.Host}
		}
		if n.Path != "" {
			t["path"] = n.Path
		}
		return t
	case "httpupgrade":
		t := map[string]any{"type": "httpupgrade"}
		if n.Host != "" {
			t["host"] = n.Host
		}
		if n.Path != "" {
			t["path"] = n.Path
		}
		return t
	default:
		t := map[string]any{"type": n.Network}
		if n.Path != "" {
			t["path"] = n.Path
		}
		if n.Host != "" && n.Network == "ws" {
			t["headers"] = map[string]string{"Host": n.Host}
		}
		return t
	}
}

// FormatClashYAML generates a Clash Meta / mihomo compatible YAML profile.
func FormatClashYAML(nodes []*protocol.Spec, serverHost string) string {
	var b strings.Builder
	var names []string

	b.WriteString("port: 7890\n")
	b.WriteString("socks-port: 7891\n")
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: info\n")
	b.WriteString("proxies:\n")

	for _, n := range nodes {
		entry := buildClashProxy(n, serverHost)
		if entry == "" {
			continue
		}
		b.WriteString(entry)
		names = append(names, n.Tag)
	}

	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: PROXY\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	for _, name := range names {
		b.WriteString("      - " + yamlQuote(name) + "\n")
	}
	b.WriteString("      - DIRECT\n")
	b.WriteString("rules:\n")
	b.WriteString("  - MATCH,PROXY\n")
	return b.String()
}

func buildClashProxy(n *protocol.Spec, serverHost string) string {
	addr := serverHost
	port := n.Port
	if n.Host != "" && strings.HasSuffix(n.Protocol, "-tls") {
		addr = n.Host
		port = 443
	}

	var b strings.Builder
	switch n.Protocol {
	case protocol.ProtoVLESSReality, protocol.ProtoVLESSHTTP2Reality:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: vless\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		if n.Protocol == protocol.ProtoVLESSHTTP2Reality {
			b.WriteString("    network: h2\n")
		} else {
			b.WriteString("    network: tcp\n")
		}
		b.WriteString("    tls: true\n")
		b.WriteString("    udp: true\n")
		if n.Flow != "" {
			fmt.Fprintf(&b, "    flow: %s\n", yamlQuote(n.Flow))
		}
		fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		fmt.Fprintf(&b, "    client-fingerprint: %s\n", fp)
		b.WriteString("    reality-opts:\n")
		fmt.Fprintf(&b, "      public-key: %s\n", yamlQuote(n.PublicKey))
		fmt.Fprintf(&b, "      short-id: %s\n", yamlQuote(n.ShortID))

	case protocol.ProtoHysteria2:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(n.SNI))
		fmt.Fprintf(&b, "    skip-cert-verify: %t\n", n.Insecure)

	case protocol.ProtoTUIC:
		cc := n.CongestionControl
		if cc == "" {
			cc = "bbr"
		}
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: tuic\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		fmt.Fprintf(&b, "    congestion-controller: %s\n", cc)
		fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(n.SNI))
		fmt.Fprintf(&b, "    skip-cert-verify: %t\n", n.Insecure)
		b.WriteString("    alpn: [h3]\n")

	case protocol.ProtoTrojan:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: trojan\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(n.SNI))
		fmt.Fprintf(&b, "    skip-cert-verify: %t\n", n.Insecure)

	case protocol.ProtoShadowsocks:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: ss\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    cipher: %s\n", yamlQuote(n.Method))
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    udp: true\n")

	case protocol.ProtoSocks:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: socks5\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		if n.Username != "" {
			fmt.Fprintf(&b, "    username: %s\n", yamlQuote(n.Username))
		}
		if n.Password != "" {
			fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		}
		b.WriteString("    udp: true\n")

	case protocol.ProtoVLESSWSTLS, protocol.ProtoVLESSHTTPUpgradeTLS, protocol.ProtoVLESSH2TLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: vless\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		fmt.Fprintf(&b, "    tls: %t\n", n.TLS)
		if n.SNI != "" {
			fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		}
		writeClashTransport(&b, n)

	case protocol.ProtoVMessWS, protocol.ProtoVMessTCP, protocol.ProtoVMessHTTP, protocol.ProtoVMessQUIC,
		protocol.ProtoVMessWSTLS, protocol.ProtoVMessHTTPUpgradeTLS, protocol.ProtoVMessH2TLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: vmess\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		fmt.Fprintf(&b, "    alterId: %d\n", n.AlterID)
		b.WriteString("    cipher: auto\n")
		fmt.Fprintf(&b, "    tls: %t\n", n.TLS)
		if n.SNI != "" {
			fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		}
		writeClashTransport(&b, n)

	case protocol.ProtoTrojanWSTLS, protocol.ProtoTrojanHTTPUpgradeTLS, protocol.ProtoTrojanH2TLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: trojan\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		if n.SNI != "" {
			fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(n.SNI))
		}
		writeClashTransport(&b, n)

	default:
		return ""
	}
	return b.String()
}

func writeClashTransport(b *strings.Builder, n *protocol.Spec) {
	switch n.Network {
	case "http":
		b.WriteString("    network: h2\n")
		b.WriteString("    h2-opts:\n")
		if n.Host != "" {
			fmt.Fprintf(b, "      host: [%s]\n", yamlQuote(n.Host))
		}
		if n.Path != "" {
			fmt.Fprintf(b, "      path: %s\n", yamlQuote(n.Path))
		}
	case "ws", "httpupgrade":
		b.WriteString("    network: ws\n")
		b.WriteString("    ws-opts:\n")
		fmt.Fprintf(b, "      path: %s\n", yamlQuote(n.Path))
		if n.Host != "" {
			b.WriteString("      headers:\n")
			fmt.Fprintf(b, "        Host: %s\n", yamlQuote(n.Host))
		}
	case "quic":
		b.WriteString("    network: quic\n")
	default:
		b.WriteString("    network: tcp\n")
	}
}

func yamlQuote(s string) string {
	return strconv.Quote(s)
}
