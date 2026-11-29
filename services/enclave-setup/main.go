// enclave-setup is the first-boot setup wizard. It serves plain web pages on
// port 8090 until setup is finished: on the machine itself (127.0.0.1) with
// no PIN, from another computer on the network with the PIN shown on the
// machine's console.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/suspiciousMans/enclave-os/services/setup"
)

type execRunner struct{}

func (execRunner) Run(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

// dryRunner logs commands (secrets on stdin are not printed).
type dryRunner struct{}

func (dryRunner) Run(stdin, name string, args ...string) ([]byte, error) {
	log.Printf("dry-run: %s %s (stdin %d bytes)", name, strings.Join(args, " "), len(stdin))
	return nil, nil
}

func addrs(port string) []string {
	var out []string
	ifs, _ := net.InterfaceAddrs()
	for _, a := range ifs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			out = append(out, "http://"+n.IP.String()+":"+port)
		}
	}
	return out
}

func main() {
	listen := flag.String("listen", ":8090", "listen address")
	root := flag.String("root", "/", "filesystem root")
	dry := flag.Bool("dry-run", false, "don't change the system; log what would run")
	pin := flag.String("pin", "", "fixed PIN (default: random)")
	flag.Parse()

	s := &setup.Server{Root: *root, Run: execRunner{}, PIN: *pin}
	if *dry {
		s.Run = dryRunner{}
	}
	if s.PIN == "" {
		s.PIN = setup.NewPIN()
	}
	if err := s.Load(); err != nil {
		log.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(*listen)
	urls := addrs(port)
	banner := fmt.Sprintf("\n  Set up this machine: on a computer on the same network, open\n    %s\n  and enter PIN %s\n\n", strings.Join(append(urls, "(no network address yet)")[:max(1, len(urls))], "\n    "), s.PIN)
	if !*dry {
		os.MkdirAll(filepath.Join(*root, "run/issue.d"), 0o755)
		os.WriteFile(filepath.Join(*root, "run/issue.d/40-enclave-setup.issue"), []byte(banner), 0o644)
		exec.Command("agetty", "--reload").Run()
	}
	fmt.Print(banner)
	var once sync.Once
	s.Done = func() {
		once.Do(func() {
			log.Print("setup finished; stopping")
			time.Sleep(3 * time.Second)
			os.Exit(0)
		})
	}
	srv := &http.Server{Addr: *listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
