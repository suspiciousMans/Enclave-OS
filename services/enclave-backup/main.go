// enclave-backup makes and restores encrypted backups of an Enclave box.
//
//	enclave-backup init                 make the backup key, print the recovery code once
//	enclave-backup new-code             print a fresh recovery code without storing a key
//	enclave-backup create [-to DIR]     back up now (to DIR, or the configured destination)
//	enclave-backup list [DIR]           list backups (no key needed)
//	enclave-backup verify FILE          check a backup decrypts end to end
//	enclave-backup restore FILE         restore (key from this box, or -code for a new box)
//	enclave-backup fetch -out FILE      download this box's latest backup from the fleet
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/suspiciousMans/enclave-os/services/backup"
)

var (
	cfgPath = flag.String("config", "/etc/enclave/backup.json", "config file")
	root    = flag.String("root", "/", "filesystem root (for restoring into a mounted disk)")
	code    = flag.String("code", "", "recovery code (restore on a new machine); or set ENCLAVE_RECOVERY_CODE")
	to      = flag.String("to", "", "create: destination folder (overrides config)")
	out     = flag.String("out", "", "fetch: file to write")
	dry     = flag.Bool("dry-run", false, "restore: only list what would be restored")
	asJSON  = flag.Bool("json", false, "machine-readable output")
)

// defaultStamp is where "the last backup" is recorded unless the config says
// otherwise (backup.json "stamp").
const defaultStamp = "/var/lib/enclave/backup/last"

func stampPath(c backup.Config) string {
	if c.Stamp != "" {
		return c.Stamp
	}
	return defaultStamp
}

func loadConfig() backup.Config {
	c := backup.DefaultConfig()
	if b, err := os.ReadFile(*cfgPath); err == nil {
		if err := json.Unmarshal(b, &c); err != nil {
			log.Fatalf("%s: %v", *cfgPath, err)
		}
	}
	return c
}

// The key is stored as a systemd credential, sealed to the TPM when there is one.
func loadKey(c backup.Config) (backup.Key, error) {
	cc := *code
	if cc == "" {
		cc = os.Getenv("ENCLAVE_RECOVERY_CODE")
	}
	if cc != "" {
		return backup.ParseRecoveryCode(cc)
	}
	b, err := exec.Command("systemd-creds", "decrypt", "--name=enclave.backup-key", c.KeyCred, "-").Output()
	if err != nil {
		return backup.Key{}, fmt.Errorf("no backup key on this machine (run enclave-backup init, or pass -code): %v", err)
	}
	return backup.ParseRecoveryCode(string(b))
}

func initKey(c backup.Config) {
	if _, err := os.Stat(c.KeyCred); err == nil {
		log.Fatalf("a backup key already exists (%s); delete it first to make a new one (old backups need the old code)", c.KeyCred)
	}
	k, err := backup.NewKey()
	if err != nil {
		log.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(c.KeyCred), 0o700)
	cmd := exec.Command("systemd-creds", "encrypt", "--with-key=auto", "--name=enclave.backup-key", "-", c.KeyCred)
	cmd.Stdin = strings.NewReader(k.RecoveryCode())
	if b, err := cmd.CombinedOutput(); err != nil {
		log.Fatalf("seal key: %v: %s", err, b)
	}
	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(map[string]string{"recovery_code": k.RecoveryCode(), "key_id": k.ID()})
		return
	}
	fmt.Printf("Backup key created (id %s).\n\nRecovery code. Write it down and keep it somewhere safe, away from this machine.\nYou need it to restore onto a new machine. It is not shown again.\n\n    %s\n\n", k.ID(), k.RecoveryCode())
}

func hostname() string { h, _ := os.Hostname(); return h }

func header() backup.Header {
	h := backup.Header{Created: time.Now().UTC(), Host: hostname()}
	if b, err := os.ReadFile(filepath.Join(*root, "usr/share/enclave/client.json")); err == nil {
		var c struct{ Client string }
		json.Unmarshal(b, &c)
		h.Client = c.Client
	}
	if b, err := exec.Command("bootc", "status", "--format=json").Output(); err == nil {
		var st struct {
			Status struct {
				Booted struct {
					Image struct{ Image struct{ Image string } }
				}
			}
		}
		json.Unmarshal(b, &st)
		h.Image = st.Status.Booted.Image.Image.Image
	}
	return h
}

func create(c backup.Config) {
	dest := c.Destination
	if *to != "" {
		dest = "dir:" + *to
	}
	if dest == "" || dest == "off" {
		log.Fatal("backups are off; set destination in " + *cfgPath + " or pass -to DIR")
	}
	k, err := loadKey(c)
	if err != nil {
		log.Fatal(err)
	}
	h := header()
	h.Contents = c.Paths
	name := fmt.Sprintf("enclave-%s-%s.ebk", h.Host, h.Created.Format("20060102-150405"))
	var buf bytes.Buffer
	var w io.Writer = &buf
	var f *os.File
	if dir, ok := strings.CutPrefix(dest, "dir:"); ok {
		os.MkdirAll(dir, 0o700)
		f, err = os.OpenFile(filepath.Join(dir, name+".part"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		w = f
	}
	bw, err := backup.NewWriter(w, k, h)
	if err != nil {
		log.Fatal(err)
	}
	n, err := backup.Archive(bw, *root, c)
	if err == nil {
		err = bw.Close()
	}
	if err != nil {
		log.Fatalf("backup failed: %v", err)
	}
	where := ""
	if f != nil {
		f.Sync()
		f.Close()
		dir := strings.TrimPrefix(dest, "dir:")
		if err := os.Rename(filepath.Join(dir, name+".part"), filepath.Join(dir, name)); err != nil {
			log.Fatal(err)
		}
		prune(dir, c.Keep)
		where = filepath.Join(dir, name)
	} else if dest == "fleet" {
		if err := upload(name, &buf); err != nil {
			log.Fatalf("upload to fleet: %v", err)
		}
		where = "fleet control plane (" + name + ")"
	} else {
		log.Fatalf("unknown destination %q", dest)
	}
	st := stampPath(c)
	os.MkdirAll(filepath.Dir(st), 0o700)
	os.WriteFile(st, []byte(where+"\n"), 0o600)
	fmt.Printf("backed up %d files to %s\n", n, where)
}

func prune(dir string, keep int) {
	if keep <= 0 {
		return
	}
	m, _ := filepath.Glob(filepath.Join(dir, "enclave-"+hostname()+"-*.ebk"))
	sort.Strings(m)
	for len(m) > keep {
		os.Remove(m[0])
		m = m[1:]
	}
}

type device struct{ DeviceID, Secret string }

func fleet() (string, device, error) {
	var cfg struct {
		ControlPlane string `json:"control_plane"`
	}
	var d device
	b, err := os.ReadFile("/etc/enclave/fleet.json")
	if err != nil {
		return "", d, errors.New("no fleet config on this machine")
	}
	json.Unmarshal(b, &cfg)
	b, err = os.ReadFile("/var/lib/enclave-fleet/device.json")
	if err != nil {
		return "", d, errors.New("this machine is not enrolled in a fleet")
	}
	var raw struct {
		DeviceID string `json:"device_id"`
		Secret   string `json:"secret"`
	}
	json.Unmarshal(b, &raw)
	return strings.TrimSuffix(cfg.ControlPlane, "/"), device{raw.DeviceID, raw.Secret}, nil
}

func upload(name string, body io.Reader) error {
	cp, d, err := fleet()
	if err != nil {
		return err
	}
	req, _ := http.NewRequest("POST", cp+"/v1/backup?name="+name, body)
	req.Header.Set("Authorization", "Device "+d.DeviceID+":"+d.Secret)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s", resp.Status, b)
	}
	return nil
}

func fetch() {
	if *out == "" {
		log.Fatal("fetch needs -out FILE")
	}
	cp, d, err := fleet()
	if err != nil {
		log.Fatal(err)
	}
	req, _ := http.NewRequest("GET", cp+"/v1/backup/latest", nil)
	req.Header.Set("Authorization", "Device "+d.DeviceID+":"+d.Secret)
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Fatalf("fleet: %s", resp.Status)
	}
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	n, err := io.Copy(f, resp.Body)
	if err != nil || f.Close() != nil {
		log.Fatal(err)
	}
	fmt.Printf("downloaded %d bytes to %s\n", n, *out)
}

func list(dir string) {
	m, _ := filepath.Glob(filepath.Join(dir, "*.ebk"))
	sort.Strings(m)
	var rows []map[string]any
	for _, p := range m {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		h, _, err := backup.ReadHeader(f)
		st, _ := f.Stat()
		f.Close()
		if err != nil {
			continue
		}
		rows = append(rows, map[string]any{"file": p, "created": h.Created, "host": h.Host, "client": h.Client, "key_id": h.KeyID, "bytes": st.Size()})
		if !*asJSON {
			fmt.Printf("%s  %s  host=%s key=%s  %.1f MB\n", h.Created.Format("2006-01-02 15:04"), filepath.Base(p), h.Host, h.KeyID, float64(st.Size())/1e6)
		}
	}
	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(rows)
	}
}

func open(c backup.Config, file string) (backup.Header, io.Reader, func()) {
	k, err := loadKey(c)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		log.Fatal(err)
	}
	h, r, err := backup.NewReader(f, k)
	if err != nil {
		log.Fatal(err)
	}
	return h, r, func() { f.Close() }
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		flag.Usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], parseInterleaved(os.Args[2:])
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	c := loadConfig()
	switch cmd {
	case "init":
		initKey(c)
	case "new-code":
		// A recovery code with no key stored on the box: for provisioning a
		// fleet, or for a machine with no TPM/systemd-creds to seal a key to.
		k, err := backup.NewKey()
		if err != nil {
			log.Fatal(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(map[string]string{"recovery_code": k.RecoveryCode(), "key_id": k.ID()})
			return
		}
		fmt.Println(k.RecoveryCode())
	case "create":
		create(c)
	case "list":
		dir := arg(0)
		if dir == "" {
			dir = strings.TrimPrefix(c.Destination, "dir:")
		}
		list(dir)
	case "verify":
		h, r, done := open(c, arg(0))
		defer done()
		n, err := backup.Extract(r, "", func(string, int64) {})
		if err != nil {
			log.Fatalf("FAILED: %v", err)
		}
		fmt.Printf("backup OK: %d files from %s, made %s\n", n, h.Host, h.Created.Format(time.RFC3339))
	case "restore":
		h, r, done := open(c, arg(0))
		defer done()
		var lister func(string, int64)
		if *dry {
			lister = func(name string, size int64) { fmt.Printf("%10d  %s\n", size, name) }
		}
		n, err := backup.Extract(r, *root, lister)
		if err != nil {
			log.Fatalf("restore failed after %d files: %v", n, err)
		}
		if *dry {
			fmt.Printf("%d files would be restored from %s (%s)\n", n, h.Host, h.Created.Format(time.RFC3339))
			return
		}
		fmt.Printf("restored %d files from %s (%s). Reboot to start with the restored settings.\n", n, h.Host, h.Created.Format(time.RFC3339))
		fmt.Println("Note: provider API keys sealed to the old machine's TPM must be entered again (enclave-set-key).")
	case "fetch":
		fetch()
	default:
		flag.Usage()
		os.Exit(2)
	}
}

// parseInterleaved accepts flags before or after the positional arguments.
func parseInterleaved(args []string) []string {
	var pos []string
	for {
		flag.CommandLine.Parse(args)
		if flag.NArg() == 0 {
			return pos
		}
		pos = append(pos, flag.Arg(0))
		args = flag.Args()[1:]
	}
}
