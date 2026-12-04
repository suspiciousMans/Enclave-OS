// enclave-fleetd is the Enclave fleet control plane: enrollment, heartbeats,
// staged rollouts by channel, maintenance windows and audit log collection.
// Every client runs its own (fleet.mode=onprem); Enclave the company does not
// host one, monitor client machines or receive anything from them.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/suspiciousMans/enclave-os/services/fleet"
)

func main() {
	listen := flag.String("listen", ":8443", "listen address")
	dataDir := flag.String("data", "/var/lib/enclave-fleetd", "state directory")
	cert := flag.String("tls-cert", "", "TLS certificate (put a TLS proxy in front if empty)")
	key := flag.String("tls-key", "", "TLS key")
	sso := flag.String("sso", "", "dashboard single sign-on config (JSON: provider google|entra|oidc, client_id, allowed_domains...)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: enclave-fleetd [flags]            run the control plane
       enclave-fleetd [flags] enroll-token <client>   make a one-time enroll token`)
		flag.PrintDefaults()
	}
	flag.Parse()
	os.MkdirAll(*dataDir, 0o700)
	st, err := fleet.OpenStore(filepath.Join(*dataDir, "fleet.json"))
	if err != nil {
		log.Fatal(err)
	}
	if flag.Arg(0) == "seed-demo" {
		st.SeedDemo(time.Now())
		fmt.Println("added demo machines")
		return
	}
	if flag.Arg(0) == "enroll-token" && flag.Arg(1) != "" {
		t, err := st.AddEnrollToken(flag.Arg(1))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(t)
		return
	}
	admin := os.Getenv("ENCLAVE_FLEET_ADMIN_TOKEN")
	if admin == "" {
		p := filepath.Join(*dataDir, "admin-token")
		if b, err := os.ReadFile(p); err == nil {
			admin = string(bytes.TrimSpace(b))
		} else {
			admin = fleet.NewToken()
			os.WriteFile(p, []byte(admin+"\n"), 0o600)
			log.Printf("created admin token in %s", p)
		}
	}
	srv := &fleet.Server{Store: st, AdminToken: admin, AuditDir: filepath.Join(*dataDir, "audit"), BackupDir: filepath.Join(*dataDir, "backups")}
	if *sso != "" {
		if srv.SSO, err = fleet.LoadAdminSSO(*sso, filepath.Join(*dataDir, "session-key")); err != nil {
			log.Fatalf("sso: %v", err)
		}
	}
	ds, _ := st.Snapshot()
	b, _ := json.Marshal(map[string]any{"listen": *listen, "devices": len(ds)})
	log.Printf("enclave-fleetd %s", b)
	if *cert != "" {
		log.Fatal(http.ListenAndServeTLS(*listen, *cert, *key, srv.Handler()))
	}
	log.Fatal(http.ListenAndServe(*listen, srv.Handler()))
}
