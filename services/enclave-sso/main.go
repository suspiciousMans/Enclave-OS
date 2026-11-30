// enclave-sso sets up staff sign-in from /etc/enclave/sso.json.
//
//	enclave-sso apply              write sssd/pam/nss config and start sssd
//	enclave-sso join-ad USER       join the Active Directory domain (password on stdin), then apply
//	enclave-sso status             show the sign-in setup and whether the directory answers
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/suspiciousMans/enclave-os/services/sso"
)

func load(p string) sso.Config {
	var c sso.Config
	b, err := os.ReadFile(p)
	if err != nil {
		log.Fatalf("%s: %v", p, err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		log.Fatalf("%s: %v", p, err)
	}
	return c
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func apply(c sso.Config, root string) {
	if c.Login == nil {
		fmt.Println("no computer sign-in configured (local accounts only)")
		return
	}
	files, err := c.Login.Render()
	if err != nil {
		log.Fatal(err)
	}
	for p, body := range files {
		dst := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(dst), 0o755)
		mode := os.FileMode(0o644)
		if strings.HasPrefix(p, "/etc/sssd/") || strings.HasPrefix(p, "/etc/sudoers.d/") {
			mode = 0o600
			if strings.HasPrefix(p, "/etc/sudoers.d/") {
				mode = 0o440
			}
		}
		if old, err := os.ReadFile(dst); err == nil && !strings.Contains(string(old), "enclave-sso") {
			os.WriteFile(dst+".before-enclave-sso", old, mode)
		}
		if err := os.WriteFile(dst+".tmp", []byte(body), mode); err != nil {
			log.Fatal(err)
		}
		if err := os.Rename(dst+".tmp", dst); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", p)
	}
	if root == "/" && len(files) > 0 {
		// Before a domain join sssd can't start yet; join-ad restarts it after.
		if err := run("systemctl", "enable", "sssd.service"); err != nil {
			log.Printf("enable sssd: %v", err)
		}
		if err := run("systemctl", "restart", "sssd.service"); err != nil {
			log.Printf("sssd not running yet (%v); it starts once the machine has joined the directory", err)
		}
	}
}

func main() {
	log.SetFlags(0)
	cfgPath := flag.String("config", "/etc/enclave/sso.json", "config file")
	root := flag.String("root", "/", "write files under this root (for image builds/tests)")
	flag.Parse()
	c := load(*cfgPath)
	switch flag.Arg(0) {
	case "apply":
		apply(c, *root)
	case "join-ad":
		if c.Login == nil || c.Login.Provider != "ad" {
			log.Fatal("sso.json login.provider is not \"ad\"")
		}
		user := flag.Arg(1)
		if user == "" {
			log.Fatal("usage: enclave-sso join-ad USER  (password on stdin)")
		}
		pw, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		apply(c, *root) // smb.conf and krb5.conf first; net reads them
		args := []string{"ads", "join", "-U", user}
		if len(c.Login.Servers) > 0 {
			// Talk to the named DC (newer Samba ignores "password server" when
			// looking for one), and there's no AD DNS to register in.
			args = append(args, "-S", c.Login.Servers[0], "--no-dns-updates")
		}
		if c.Login.OU != "" {
			args = append(args, "createcomputer="+c.Login.OU)
		}
		cmd := exec.Command("net", args...)
		// net takes the password from $PASSWD, so it never shows in the process list.
		cmd.Env = append(os.Environ(), "PASSWD="+strings.TrimRight(pw, "\r\n"))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			log.Fatalf("domain join failed: %v", err)
		}
		run("systemctl", "restart", "sssd.service")
		fmt.Printf("joined %s; directory users can now sign in\n", c.Login.Domain)
	case "status":
		if c.Login != nil {
			fmt.Printf("computer sign-in: %s %s\n", c.Login.Provider, c.Login.Domain)
			if c.Login.Provider == "ad" {
				run("net", "ads", "testjoin")
			}
			run("systemctl", "is-active", "sssd.service")
		} else {
			fmt.Println("computer sign-in: local accounts only")
		}
		if c.Web != nil {
			fmt.Printf("web sign-in: %s (client %s)\n", c.Web.Provider, c.Web.ClientID)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: enclave-sso [-config F] apply | join-ad USER | status")
		os.Exit(2)
	}
}
