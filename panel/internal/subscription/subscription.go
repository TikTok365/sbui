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
	case protocol.ProtoVLESSReality:
		return map[string]any{
			"type":        "vless",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"uuid":        n.UUID,
			"flow":        n.Flow,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{
					"enabled":    true,
					"public_key": n.PublicKey,
					"short_id":   n.ShortID,
				},
			},
		}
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
		return map[string]any{
			"type":               "tuic",
			"tag":                n.Tag,
			"server":             addr,
			"server_port":        port,
			"uuid":               n.UUID,
			"password":           n.Password,
			"congestion_control": "bbr",
			"tls": map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"alpn":        []string{"h3"},
				"insecure":    n.Insecure,
			},
		}
	case protocol.ProtoAnyTLS:
		return map[string]any{
			"type":        "anytls",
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
	case protocol.ProtoShadowsocks:
		return map[string]any{
			"type":        "shadowsocks",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"method":      n.Method,
			"password":    n.Password,
		}
	case protocol.ProtoVLESSWSTLS, protocol.ProtoVLESSHTTPUpgradeTLS, protocol.ProtoVLESSH2TLS:
		return map[string]any{
			"type":        "vless",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"uuid":        n.UUID,
			"tls":         map[string]any{"enabled": true, "server_name": n.SNI},
			"transport":   buildClientTransport(n),
		}
	case protocol.ProtoVMessWSTLS, protocol.ProtoVMessHTTPUpgradeTLS, protocol.ProtoVMessH2TLS:
		return map[string]any{
			"type":        "vmess",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"uuid":        n.UUID,
			"security":    "auto",
			"tls":         map[string]any{"enabled": true, "server_name": n.SNI},
			"transport":   buildClientTransport(n),
		}
	case protocol.ProtoTrojanWSTLS, protocol.ProtoTrojanH2TLS:
		return map[string]any{
			"type":        "trojan",
			"tag":         n.Tag,
			"server":      addr,
			"server_port": port,
			"password":    n.Password,
			"tls":         map[string]any{"enabled": true, "server_name": n.SNI},
			"transport":   buildClientTransport(n),
		}
	default:
		return nil
	}
}

func buildClientTransport(n *protocol.Spec) map[string]any {
	t := map[string]any{
		"type": n.Network,
		"path": n.Path,
	}
	if n.Host != "" && (n.Network == "ws" || n.Network == "httpupgrade") {
		t["headers"] = map[string]string{"Host": n.Host}
	}
	return t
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
	case protocol.ProtoVLESSReality:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: vless\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		b.WriteString("    network: tcp\n")
		b.WriteString("    tls: true\n")
		b.WriteString("    udp: true\n")
		if n.Flow != "" {
			fmt.Fprintf(&b, "    flow: %s\n", yamlQuote(n.Flow))
		}
		fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		b.WriteString("    client-fingerprint: chrome\n")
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
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: tuic\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    congestion-controller: bbr\n")
		fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(n.SNI))
		fmt.Fprintf(&b, "    skip-cert-verify: %t\n", n.Insecure)
		b.WriteString("    alpn: [h3]\n")
	case protocol.ProtoAnyTLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: anytls\n")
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
	case protocol.ProtoVLESSWSTLS, protocol.ProtoVLESSHTTPUpgradeTLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: vless\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		b.WriteString("    tls: true\n")
		fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		b.WriteString("    network: ws\n")
		b.WriteString("    ws-opts:\n")
		fmt.Fprintf(&b, "      path: %s\n", yamlQuote(n.Path))
		if n.Host != "" {
			b.WriteString("      headers:\n")
			fmt.Fprintf(&b, "        Host: %s\n", yamlQuote(n.Host))
		}
	case protocol.ProtoVMessWSTLS, protocol.ProtoVMessHTTPUpgradeTLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: vmess\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		b.WriteString("    alterId: 0\n")
		b.WriteString("    cipher: auto\n")
		b.WriteString("    tls: true\n")
		fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		b.WriteString("    network: ws\n")
		b.WriteString("    ws-opts:\n")
		fmt.Fprintf(&b, "      path: %s\n", yamlQuote(n.Path))
		if n.Host != "" {
			b.WriteString("      headers:\n")
			fmt.Fprintf(&b, "        Host: %s\n", yamlQuote(n.Host))
		}
	case protocol.ProtoTrojanWSTLS:
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Tag))
		b.WriteString("    type: trojan\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(addr))
		fmt.Fprintf(&b, "    port: %d\n", port)
		fmt.Fprintf(&b, "    password: %s\n", yamlQuote(n.Password))
		fmt.Fprintf(&b, "    sni: %s\n", yamlQuote(n.SNI))
		b.WriteString("    network: ws\n")
		b.WriteString("    ws-opts:\n")
		fmt.Fprintf(&b, "      path: %s\n", yamlQuote(n.Path))
		if n.Host != "" {
			b.WriteString("      headers:\n")
			fmt.Fprintf(&b, "        Host: %s\n", yamlQuote(n.Host))
		}
	default:
		return ""
	}
	return b.String()
}

func yamlQuote(s string) string {
	return strconv.Quote(s)
}
