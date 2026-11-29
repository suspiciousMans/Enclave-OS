// enclave-fleet-agent runs on every Enclave OS box: it enrolls with the
// control plane, reports health, ships the audit log and applies updates.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/suspiciousMans/enclave-os/services/fleet"
)

const version = "0.2.0"

func main() {
	cfgPath := flag.String("config", "/etc/enclave/fleet.json", "config file")
	once := flag.Bool("once", false, "run one cycle and exit")
	every := flag.Duration("interval", 5*time.Minute, "time between cycles")
	flag.Parse()

	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg fleet.AgentConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Fatal(err)
	}
	if cfg.GatewayHealth == "" {
		cfg.GatewayHealth = "http://127.0.0.1:8088/healthz"
	}
	if cfg.ModelHealth == "" {
		cfg.ModelHealth = "http://127.0.0.1:8081/health"
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/enclave-fleet"
	}
	a := &fleet.Agent{Cfg: cfg, Run: fleet.ExecRunner{}, HTTP: &http.Client{Timeout: 60 * time.Second}, Now: time.Now, Version: version, Log: log.Printf}
	for {
		res, err := a.Once()
		if err != nil {
			log.Printf("cycle failed: %v", err)
		} else {
			log.Print(res)
		}
		if *once {
			if err != nil {
				os.Exit(1)
			}
			return
		}
		time.Sleep(*every)
	}
}
