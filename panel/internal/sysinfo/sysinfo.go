package sysinfo

import (
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Snapshot contains lightweight host metrics for the dashboard.
type Snapshot struct {
	OS           string  `json:"os"`
	Arch         string  `json:"arch"`
	NumCPU       int     `json:"num_cpu"`
	GoVersion    string  `json:"go_version"`
	UptimeSec    int64   `json:"uptime_sec"`
	MemTotalMB   uint64  `json:"mem_total_mb"`
	MemUsedMB    uint64  `json:"mem_used_mb"`
	MemPercent   float64 `json:"mem_percent"`
	LoadAvg      string  `json:"load_avg"`
	PanelMemMB   float64 `json:"panel_mem_mb"`
	CaddyRunning bool    `json:"caddy_running"`
	PublicIP     string  `json:"public_ip"`
}

// Collector caches public IP lookups and reads Linux procfs metrics when available.
type Collector struct {
	mu           sync.Mutex
	cachedIP     string
	cachedAt     time.Time
	configuredIP string
	mockMode     bool
}

func NewCollector(publicHost string, mockMode bool) *Collector {
	return &Collector{configuredIP: strings.TrimSpace(publicHost), mockMode: mockMode}
}

// PublicIP returns the configured host or a cached public IP lookup.
func (c *Collector) PublicIP() string {
	if c.configuredIP != "" {
		return c.configuredIP
	}
	c.mu.Lock()
	if c.cachedIP != "" && time.Since(c.cachedAt) < 15*time.Minute {
		ip := c.cachedIP
		c.mu.Unlock()
		return ip
	}
	c.mu.Unlock()

	if c.mockMode {
		return "127.0.0.1"
	}

	ip := fetchPublicIP()
	if ip == "" {
		ip = "127.0.0.1"
	}
	c.mu.Lock()
	c.cachedIP = ip
	c.cachedAt = time.Now()
	c.mu.Unlock()
	return ip
}

// Collect returns the current host snapshot.
func (c *Collector) Collect() Snapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s := Snapshot{
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		NumCPU:     runtime.NumCPU(),
		GoVersion:  runtime.Version(),
		PanelMemMB: float64(m.Alloc) / 1024 / 1024,
		PublicIP:   c.PublicIP(),
	}

	if runtime.GOOS == "linux" {
		s.UptimeSec = readLinuxUptime()
		s.MemTotalMB, s.MemUsedMB, s.MemPercent = readLinuxMem()
		s.LoadAvg = readLinuxLoad()
		if !c.mockMode {
			if err := exec.Command("pgrep", "-f", "/usr/local/bin/caddy").Run(); err == nil {
				s.CaddyRunning = true
			}
		}
	}
	return s
}

func readLinuxUptime() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return int64(v)
}

func readLinuxMem() (totalMB, usedMB uint64, pct float64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
		}
	}
	if totalKB == 0 {
		return 0, 0, 0
	}
	usedKB := totalKB - availKB
	return totalKB / 1024, usedKB / 1024, float64(usedKB) * 100 / float64(totalKB)
}

func readLinuxLoad() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(b))
	if len(fields) >= 3 {
		return strings.Join(fields[:3], " ")
	}
	return ""
}

func fetchPublicIP() string {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://one.one.one.one/cdn-cgi/trace")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		}
	}
	return ""
}
