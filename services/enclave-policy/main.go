// enclave-policy applies and checks policy packs.
//
//	enclave-policy list                    packs on this image
//	enclave-policy show [PACK]             what a pack sets
//	enclave-policy apply [-client F]       image build: write the client's pack into config files
//	enclave-policy check [-json]           does the running box meet its pack? (writes /run/enclave/policy-check.json)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/policy"
)

func main() {
	log.SetFlags(0)
	root := flag.String("root", "/", "filesystem root")
	packs := flag.String("packs", policy.PackDir, "pack directory")
	client := flag.String("client", "/usr/share/enclave/client.json", "client.json")
	asJSON := flag.Bool("json", false, "JSON output")
	flag.Parse()
	dir := filepath.Join(*root, *packs)
	switch flag.Arg(0) {
	case "list":
		m, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, f := range m {
			if p, err := policy.LoadFile(f); err == nil {
				fmt.Printf("%-18s %s\n", p.Name, p.Title)
			}
		}
	case "show":
		name := flag.Arg(1)
		var p *policy.Pack
		var err error
		if name == "" {
			if p = policy.Current(*root); p == nil {
				err = fmt.Errorf("no pack applied")
			}
		} else {
			p, err = policy.Load(dir, name)
		}
		if err != nil {
			log.Fatal(err)
		}
		b, _ := json.MarshalIndent(p, "", "  ")
		fmt.Println(string(b))
	case "apply":
		c, err := policy.ReadClient(filepath.Join(*root, *client))
		if err != nil {
			log.Fatal(err)
		}
		p, err := policy.Load(dir, c.PolicyPack)
		if err != nil {
			log.Fatalf("policy pack: %v", err)
		}
		a, err := policy.Apply(p, c, *root)
		if err != nil {
			log.Fatal(err)
		}
		for _, u := range a.Disable {
			if b, err := exec.Command("systemctl", "--root", *root, "disable", u).CombinedOutput(); err != nil {
				log.Printf("disable %s: %v %s", u, err, b)
			}
		}
		fmt.Printf("applied policy pack %q (%s): %s\n", p.Name, p.Title, strings.Join(a.Files, " "))
	case "check":
		// check [PACK]: the applied pack, or how this machine fares against another
		// one (nothing is written then).
		p := policy.Current(*root)
		other := flag.Arg(1) != ""
		if other {
			var err error
			if p, err = policy.Load(dir, flag.Arg(1)); err != nil {
				log.Fatal(err)
			}
		}
		if p == nil {
			log.Fatal("no policy pack applied on this machine")
		}
		rs := policy.Check(p, policy.Probe{Root: *root, Now: time.Now, Run: func(n string, a ...string) ([]byte, error) { return exec.Command(n, a...).Output() }})
		sum := policy.Summarize(p.Name, rs)
		if b, err := json.Marshal(sum); err == nil && !other {
			os.MkdirAll(filepath.Join(*root, "run/enclave"), 0o755)
			os.WriteFile(filepath.Join(*root, "run/enclave/policy-check.json"), b, 0o644)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(map[string]any{"pack": p.Name, "results": rs, "summary": sum})
		} else {
			fmt.Printf("Policy pack: %s (%s)\n", p.Title, p.Name)
			for _, r := range rs {
				mark := "PASS"
				if !r.OK {
					mark = "FAIL"
				}
				fmt.Printf("  %s  %s", mark, r.Title)
				if r.Detail != "" {
					fmt.Printf(" (%s)", r.Detail)
				}
				fmt.Println()
			}
			fmt.Printf("%d of %d checks pass\n", sum.Passed, sum.Total)
		}
		if sum.Passed < sum.Total {
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: enclave-policy [flags] list | show [PACK] | apply | check [PACK]")
		os.Exit(2)
	}
}
