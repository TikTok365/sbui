package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Sample represents incremental traffic bytes observed for one inbound tag.
type Sample struct {
	Upload   int64
	Download int64
}

// Collector retrieves incremental per-node traffic deltas from a proxy core backend.
type Collector interface {
	Collect(ctx context.Context) (map[string]Sample, error)
}

// NoopCollector is used when no live traffic API is configured.
type NoopCollector struct{}

func (NoopCollector) Collect(context.Context) (map[string]Sample, error) {
	return nil, nil
}

// ClashCollector polls sing-box's experimental Clash API (/connections) and emits
// per-inbound traffic deltas. It degrades gracefully when the API is unavailable.
type ClashCollector struct {
	baseURL string
	secret  string
	client  *http.Client

	mu   sync.Mutex
	seen map[string]Sample // conn ID -> last seen cumulative bytes
}

// NewClashCollector creates a collector targeting a local Clash API (e.g. http://127.0.0.1:9090).
func NewClashCollector(baseURL, secret string) *ClashCollector {
	return &ClashCollector{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		secret:  strings.TrimSpace(secret),
		client: &http.Client{
			Timeout: 3 * time.Second,
		},
		seen: make(map[string]Sample),
	}
}

type clashConnectionsResp struct {
	Connections []struct {
		ID       string `json:"id"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
		Metadata struct {
			InboundName string `json:"inboundName"`
			Inbound     string `json:"inbound"`
			InboundTag  string `json:"inboundTag"`
		} `json:"metadata"`
		RulePayload string `json:"rulePayload"`
	} `json:"connections"`
}

func (c *ClashCollector) Collect(ctx context.Context) (map[string]Sample, error) {
	if c.baseURL == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/connections", nil)
	if err != nil {
		return nil, nil
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		// Smooth degradation: Clash API not enabled or temporarily unreachable.
		return nil, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}

	var body clashConnectionsResp
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, nil
	}

	deltas := make(map[string]Sample)
	nextSeen := make(map[string]Sample, len(body.Connections))

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, conn := range body.Connections {
		if conn.ID == "" {
			continue
		}
		tag := conn.Metadata.InboundName
		if tag == "" {
			tag = conn.Metadata.Inbound
		}
		if tag == "" {
			tag = conn.Metadata.InboundTag
		}
		if tag == "" {
			continue
		}
		prev := c.seen[conn.ID]
		du := conn.Upload - prev.Upload
		dd := conn.Download - prev.Download
		if du < 0 {
			du = conn.Upload
		}
		if dd < 0 {
			dd = conn.Download
		}
		nextSeen[conn.ID] = Sample{Upload: conn.Upload, Download: conn.Download}
		if du > 0 || dd > 0 {
			cur := deltas[tag]
			cur.Upload += du
			cur.Download += dd
			deltas[tag] = cur
		}
	}
	c.seen = nextSeen
	return deltas, nil
}
