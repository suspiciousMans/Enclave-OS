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
		if err := run("systemctl", "enable", "--now", "sssd.service"); err != nil {
			log.Fatalf("start sssd: %v", err)
		}
		run("systemctl", "restart", "sssd.service")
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
		args := []string{"join", "--domain", c.Login.Domain, "--login-user", user, "--stdin-password", "--show-details"}
		if c.Login.OU != "" {
			args = append(args, "--domain-ou", c.Login.OU)
		}
		cmd := exec.Command("adcli", args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(strings.TrimRight(pw, "\r\n")), os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			log.Fatalf("domain join failed: %v", err)
		}
		apply(c, *root)
		fmt.Printf("joined %s; directory users can now sign in\n", c.Login.Domain)
	case "status":
		if c.Login != nil {
			fmt.Printf("computer sign-in: %s %s\n", c.Login.Provider, c.Login.Domain)
			if c.Login.Provider == "ad" {
				run("adcli", "testjoin", "--domain", c.Login.Domain)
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
