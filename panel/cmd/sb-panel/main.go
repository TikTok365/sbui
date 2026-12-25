package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"sbui/panel/internal/adapter"
	"sbui/panel/internal/auth"
	"sbui/panel/internal/config"
	"sbui/panel/internal/traffic"
	"sbui/panel/internal/web"
)

var version = "v1.0.0"

func main() {
	cfgPath := flag.String("config", "/etc/sing-box/panel/config.json", "path to panel config json")
	doInit := flag.Bool("init", false, "initialize config file and print credentials")
	resetPass := flag.Bool("reset-pass", false, "reset administrator password in config file")
	bind := flag.String("bind", "", "override listen bind address (127.0.0.1 or 0.0.0.0)")
	port := flag.Int("port", 0, "override listen port")
	basePath := flag.String("path", "", "override panel base path prefix")
	user := flag.String("user", "", "override admin username")
	pass := flag.String("pass", "", "admin password for -init or -reset-pass (random if empty)")
	confDir := flag.String("conf-dir", "", "override sing-box conf directory")
	logFile := flag.String("log-file", "", "override sing-box log file path")
	mockMode := flag.Bool("mock", false, "run in mock mode (skip sing-box check / systemctl)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("sb-panel " + version)
		return
	}

	if *doInit {
		cfg := config.DefaultConfig()
		if *bind != "" {
			cfg.Bind = *bind
		}
		if *port > 0 {
			cfg.Port = *port
		}
		if *basePath != "" {
			cfg.BasePath = config.NormalizeBasePath(*basePath)
		}
		if *user != "" {
			cfg.Username = *user
		}
		if *confDir != "" {
			cfg.ConfDir = *confDir
		}
		if *logFile != "" {
			cfg.LogFile = *logFile
		}
		if *mockMode {
			cfg.MockMode = true
		}
		plain := *pass
		if plain == "" {
			plain = config.RandomPassword(16)
		}
		if err := cfg.SetPassword(plain); err != nil {
			log.Fatalf("set password: %v", err)
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			log.Fatalf("save config: %v", err)
		}
		fmt.Printf("SBUI panel initialized: %s\n", *cfgPath)
		fmt.Printf("  Listen:   %s:%d\n", cfg.Bind, cfg.Port)
		fmt.Printf("  Path:     %s\n", cfg.BasePath)
		fmt.Printf("  Username: %s\n", cfg.Username)
		fmt.Printf("  Password: %s\n", plain)
		return
	}

	if *resetPass {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		if *user != "" {
			cfg.Username = *user
		}
		plain := *pass
		if plain == "" {
			plain = config.RandomPassword(16)
		}
		if err := cfg.SetPassword(plain); err != nil {
			log.Fatalf("set password: %v", err)
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			log.Fatalf("save config: %v", err)
		}
		fmt.Printf("Password reset successfully.\n")
		fmt.Printf("  Username: %s\n", cfg.Username)
		fmt.Printf("  Password: %s\n", plain)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config %s: %v (run with -init first)", *cfgPath, err)
	}
	if *bind != "" {
		cfg.Bind = *bind
	}
	if *port > 0 {
		cfg.Port = *port
	}
	if *basePath != "" {
		cfg.BasePath = config.NormalizeBasePath(*basePath)
	}
	if *confDir != "" {
		cfg.ConfDir = *confDir
	}
	if *logFile != "" {
		cfg.LogFile = *logFile
	}
	if *mockMode {
		cfg.MockMode = true
	}

	authMgr := auth.NewManager(cfg, *cfgPath)
	core := adapter.NewSingBoxAdapter(cfg)

	trafficPath := cfg.TrafficFile
	if trafficPath == "" {
		trafficPath = filepath.Join(filepath.Dir(*cfgPath), "traffic.json")
	}
	trafficStore, err := traffic.NewStore(trafficPath)
	if err != nil {
		log.Fatalf("load traffic store %s: %v", trafficPath, err)
	}
	var collector traffic.Collector = traffic.NoopCollector{}
	if cfg.ClashAPIURL != "" {
		collector = traffic.NewClashCollector(cfg.ClashAPIURL, cfg.ClashAPISecret)
	}
	interval := time.Duration(cfg.TrafficIntervalSec) * time.Second
	trafficMgr := traffic.NewManager(trafficStore, collector, core, interval)

	handler := web.NewServer(cfg, authMgr, core, trafficMgr, version)

	addr := fmt.Sprintf("%s:%d", cfg.Bind, cfg.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go trafficMgr.Start(ctx)

	go func() {
		log.Printf("sb-panel %s listening on http://%s%s (conf=%s mock=%v)", version, addr, cfg.BasePath, cfg.ConfDir, cfg.MockMode)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
