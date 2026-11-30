// Package setup is the first-boot setup wizard: a few plain web pages that a
// non-technical person can follow to name the machine, make the admin
// account, connect sign-in, fleet, cloud keys and backups, and fetch the
// right model. It runs once; finishing it turns it off.
package setup

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/suspiciousMans/enclave-os/services/backup"
	"github.com/suspiciousMans/enclave-os/services/policy"
)

// Runner runs a command with optional stdin (secrets go on stdin, never in args).
type Runner interface {
	Run(stdin, name string, args ...string) ([]byte, error)
}

// Answers is everything the person filled in.
type Answers struct {
	Hostname, TimeZone           string
	FullName, Username, Password string
	SignIn                       string // local | ad | google-ldap
	ADDomain, ADUser, ADPass     string
	ADGroup, ADAdminGroup        string
	GoogleDomain                 string
	GoogleCert, GoogleKey        string
	EnrollCode                   string
	AnthropicKey, OpenAIKey      string
	BackupDest                   string // fleet | dir | off
	BackupDir                    string
	CodeConfirmed                bool
	PullModel                    bool
}

// Machine is what the wizard knows about the box before asking anything.
type Machine struct {
	Client      string
	DisplayName string
	FleetMode   string
	Providers   map[string]bool
	Pack        *policy.Pack
	SSO         struct {
		Login *struct {
			Provider string `json:"provider"`
			Domain   string `json:"domain"`
		} `json:"login"`
	}
	Hardware map[string]string
	Zones    []string
	// Disk is `enclave-disk status`: whether the system disk is encrypted.
	Disk struct {
		Encrypted    bool `json:"encrypted"`
		TPM2         bool `json:"tpm2"`
		RecoveryKeys int  `json:"recovery_keys"`
	}
}

type Server struct {
	Root  string // filesystem root (tests use a temp dir)
	Run   Runner
	PIN   string
	Done  func() // called after setup finishes (stops the service)
	Mach  Machine
	mu    sync.Mutex
	ans   Answers
	key   backup.Key
	disk  string // disk recovery key shown in the wizard, enrolled at Finish
	authd map[string]bool
	steps []step
	Log   []Result
}

type Result struct {
	Step   string
	OK     bool
	Detail string
}

func (s *Server) path(p string) string { return filepath.Join(s.Root, p) }

// NewPIN makes a 6-digit PIN for the console banner.
func NewPIN() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	return fmt.Sprintf("%06d", n.Int64())
}

// Load reads client.json, the policy pack and hardware facts.
func (s *Server) Load() error {
	var c struct {
		Client      string          `json:"client"`
		DisplayName string          `json:"display_name"`
		Providers   map[string]bool `json:"providers"`
		Fleet       struct{ Mode string }
		SSO         json.RawMessage `json:"sso"`
	}
	if b, err := os.ReadFile(s.path("usr/share/enclave/client.json")); err == nil {
		json.Unmarshal(b, &c)
	}
	s.Mach.Client, s.Mach.DisplayName, s.Mach.Providers, s.Mach.FleetMode = c.Client, c.DisplayName, c.Providers, c.Fleet.Mode
	if b, err := os.ReadFile(s.path("etc/enclave/sso.json")); err == nil {
		json.Unmarshal(b, &s.Mach.SSO)
	}
	s.Mach.Pack = policy.Current(s.Root)
	s.Mach.Hardware = map[string]string{}
	if b, err := os.ReadFile(s.path("run/enclave/hardware.env")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				s.Mach.Hardware[k] = strings.Trim(v, `"`)
			}
		}
	}
	s.Mach.Zones = zones(s.path("usr/share/zoneinfo"))
	if b, err := s.Run.Run("", "enclave-disk", "status"); err == nil {
		json.Unmarshal(b, &s.Mach.Disk)
	}
	s.disk = DiskRecoveryKey()
	s.ans = Answers{Hostname: "enclave", TimeZone: "UTC", SignIn: "local", BackupDest: "off", PullModel: true}
	if l := s.Mach.SSO.Login; l != nil && l.Provider != "" {
		s.ans.SignIn = l.Provider
		if l.Provider == "ad" {
			s.ans.ADDomain = l.Domain
		} else {
			s.ans.GoogleDomain = l.Domain
		}
	}
	if s.mustBackup() {
		s.ans.BackupDest = "fleet"
		if s.Mach.FleetMode == "airgapped" {
			s.ans.BackupDest = "dir"
		}
	}
	var err error
	s.key, err = backup.NewKey()
	s.authd = map[string]bool{}
	s.steps = s.buildSteps()
	return err
}

func zones(dir string) []string {
	var out []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if strings.Contains(rel, "/") && regexp.MustCompile(`^[A-Z][A-Za-z_]+/[A-Za-z_/-]+$`).MatchString(rel) && !strings.HasPrefix(rel, "Etc/") && !strings.HasPrefix(rel, "posix/") && !strings.HasPrefix(rel, "right/") {
			out = append(out, rel)
		}
		return nil
	})
	sort.Strings(out)
	if len(out) == 0 {
		out = []string{"America/Chicago", "America/Denver", "America/Los_Angeles", "America/New_York", "Europe/London"}
	}
	return append([]string{"UTC"}, out...)
}

func (s *Server) mustBackup() bool   { return s.Mach.Pack != nil && s.Mach.Pack.Require.Backup }
func (s *Server) mustFleet() bool    { return s.Mach.Pack != nil && s.Mach.Pack.Require.Fleet }
func (s *Server) mustDirLogin() bool { return s.Mach.Pack != nil && s.Mach.Pack.Require.SignIn }
func (s *Server) cloudOK() bool {
	if s.Mach.Pack != nil && len(s.Mach.Pack.Gateway.CloudAllowedFor) == 0 {
		return false
	}
	return s.Mach.Providers["anthropic"] || s.Mach.Providers["openai"]
}

// ---- auth: loopback is trusted (the machine's own screen); others need the PIN.

func isLocal(r *http.Request) bool {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) authed(r *http.Request) bool {
	if isLocal(r) {
		return true
	}
	c, err := r.Cookie("enclave_setup")
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authd[c.Value]
}

var pinFails = struct {
	sync.Mutex
	n    int
	last time.Time
}{}

func (s *Server) checkPIN(w http.ResponseWriter, r *http.Request) bool {
	pinFails.Lock()
	if pinFails.n >= 5 && time.Since(pinFails.last) < time.Minute {
		pinFails.Unlock()
		return false
	}
	pinFails.Unlock()
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("pin"))), []byte(s.PIN)) != 1 {
		pinFails.Lock()
		pinFails.n++
		pinFails.last = time.Now()
		pinFails.Unlock()
		return false
	}
	tok := backup.Key{}
	rand.Read(tok[:])
	id := fmt.Sprintf("%x", tok[:16])
	s.mu.Lock()
	s.authd[id] = true
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "enclave_setup", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return true
}

// DiskRecoveryKey makes a key in the style of systemd-cryptenroll's recovery
// keys: 256 random bits as 8 groups of 8 "modhex" letters, which read and type
// the same on any keyboard layout.
func DiskRecoveryKey() string {
	const modhex = "cbdefghijklnrtuv"
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	var out strings.Builder
	for i, x := range b {
		if i > 0 && i%4 == 0 {
			out.WriteByte('-')
		}
		out.WriteByte(modhex[x>>4])
		out.WriteByte(modhex[x&15])
	}
	return out.String()
}
