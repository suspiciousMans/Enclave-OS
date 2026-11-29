package fleet

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sort"
	"sync"
	"time"
)

type Device struct {
	ID         string          `json:"id"`
	Client     string          `json:"client"`
	Channel    string          `json:"channel"`
	TokenHash  string          `json:"token_hash"`
	Pinned     string          `json:"pinned_image,omitempty"`  // overrides the channel
	Reboot     string          `json:"reboot_policy,omitempty"` // window (default) | never | now
	Enrolled   time.Time       `json:"enrolled"`
	LastSeen   time.Time       `json:"last_seen"`
	Last       Heartbeat       `json:"last_heartbeat"`
	AuditCount uint64          `json:"audit_entries"`
	History    []HealthSample  `json:"history,omitempty"`
	Pending    []Command       `json:"pending_commands,omitempty"`
	CommandLog []CommandResult `json:"command_log,omitempty"`
	Wiped      bool            `json:"wiped,omitempty"`
	WipedAt    time.Time       `json:"wiped_at,omitempty"`
}

type state struct {
	EnrollTokens map[string]string   `json:"enroll_tokens"` // hash -> client name
	Devices      map[string]*Device  `json:"devices"`
	Channels     map[string]*Channel `json:"channels"`
	Window       [2]string           `json:"window"`
}

// Store is a small JSON-file database; a fleet is hundreds of boxes, not millions.
type Store struct {
	mu   sync.Mutex
	path string
	s    state
}

func OpenStore(path string) (*Store, error) {
	st := &Store{path: path, s: state{EnrollTokens: map[string]string{}, Devices: map[string]*Device{}, Channels: map[string]*Channel{}}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		for _, c := range []string{"stable", "candidate", "edge"} {
			st.s.Channels[c] = &Channel{Name: c, Percent: 100}
		}
		return st, st.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	return st, json.Unmarshal(b, &st.s)
}

func (st *Store) saveLocked() error {
	b, _ := json.MarshalIndent(st.s, "", "  ")
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, st.path)
}

func hashToken(t string) string { s := sha256.Sum256([]byte(t)); return hex.EncodeToString(s[:]) }

func NewToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// AddEnrollToken creates a one-time token that enrolls one box for client.
func (st *Store) AddEnrollToken(client string) (string, error) {
	t := NewToken()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.s.EnrollTokens[hashToken(t)] = client
	return t, st.saveLocked()
}

// Enroll trades a one-time enroll token for a device identity and secret.
func (st *Store) Enroll(enrollToken, hostname string) (*Device, string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	h := hashToken(enrollToken)
	client, ok := st.s.EnrollTokens[h]
	if !ok {
		return nil, "", errors.New("invalid or used enroll token")
	}
	delete(st.s.EnrollTokens, h)
	secret := NewToken()
	d := &Device{ID: "dev-" + NewToken()[:12], Client: client, Channel: "stable", TokenHash: hashToken(secret), Enrolled: time.Now().UTC()}
	d.Last.Hostname = hostname
	st.s.Devices[d.ID] = d
	return d, secret, st.saveLocked()
}

// Auth returns the device whose secret matches, or nil.
func (st *Store) Auth(id, secret string) *Device {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.s.Devices[id]
	if d == nil || subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(hashToken(secret))) != 1 {
		return nil
	}
	return d
}

func (st *Store) RecordHeartbeat(id string, hb Heartbeat) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.s.Devices[id]
	if d == nil {
		return errors.New("unknown device")
	}
	hb.DeviceID = id
	now := time.Now().UTC()
	d.Last, d.LastSeen = hb, now
	if hb.Health != nil {
		d.History = append(d.History, hb.Health.Sample(now, len(hb.FailedUnits)))
		if len(d.History) > historyLen {
			d.History = d.History[len(d.History)-historyLen:]
		}
	}
	for _, r := range hb.Acks {
		d.Pending = slices.DeleteFunc(d.Pending, func(c Command) bool { return c.ID == r.ID })
		d.CommandLog = append(d.CommandLog, r)
		if r.Action == ActionWipe && r.OK {
			d.Wiped, d.WipedAt = true, r.Time
		}
	}
	if len(d.CommandLog) > 50 {
		d.CommandLog = d.CommandLog[len(d.CommandLog)-50:]
	}
	d.Last.Acks = nil
	return st.saveLocked()
}

func (st *Store) AddAudit(id string, n int) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if d := st.s.Devices[id]; d != nil {
		d.AuditCount += uint64(n)
	}
	return st.saveLocked()
}

func (st *Store) DesiredFor(id string) (Desired, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.s.Devices[id]
	if d == nil {
		return Desired{}, errors.New("unknown device")
	}
	ch := st.s.Channels[d.Channel]
	out := Desired{Channel: d.Channel, WindowStart: st.s.Window[0], WindowEnd: st.s.Window[1], RebootPolicy: "window"}
	if ch != nil {
		out.Image = ch.ImageFor(d.ID)
	}
	if d.Pinned != "" {
		out.Image = d.Pinned
	}
	if d.Reboot != "" {
		out.RebootPolicy = d.Reboot
	}
	out.Commands = d.Pending
	if d.Wiped {
		out = Desired{}
	}
	return out, nil
}

// Release puts image on a channel for percent of its devices; the old image
// stays as the fallback for the rest until percent reaches 100.
func (st *Store) Release(channel, image string, percent int) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	ch := st.s.Channels[channel]
	if ch == nil {
		return errors.New("unknown channel")
	}
	if ch.Image != image {
		ch.PreviousImage, ch.Image = ch.Image, image
	}
	ch.Percent = max(0, min(100, percent))
	return st.saveLocked()
}

func (st *Store) SetDevice(id, channel, pinned, reboot string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.s.Devices[id]
	if d == nil {
		return errors.New("unknown device")
	}
	if channel != "" {
		if st.s.Channels[channel] == nil {
			return errors.New("unknown channel")
		}
		d.Channel = channel
	}
	switch reboot {
	case "", "window", "never", "now":
	default:
		return errors.New("reboot_policy: window | never | now")
	}
	d.Pinned, d.Reboot = pinned, reboot
	return st.saveLocked()
}

func (st *Store) SetWindow(start, end string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.s.Window = [2]string{start, end}
	return st.saveLocked()
}

func (st *Store) Snapshot() ([]Device, []Channel) {
	st.mu.Lock()
	defer st.mu.Unlock()
	var ds []Device
	for _, d := range st.s.Devices {
		c := *d
		c.TokenHash = ""
		ds = append(ds, c)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].Client+ds[i].ID < ds[j].Client+ds[j].ID })
	var cs []Channel
	for _, c := range st.s.Channels {
		cs = append(cs, *c)
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	return ds, cs
}

// Queue sends a lock, unlock or wipe to one box; it runs on the next heartbeat.
func (st *Store) Queue(id, action, message, by string) (Command, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.s.Devices[id]
	if d == nil {
		return Command{}, errors.New("unknown device")
	}
	switch action {
	case ActionLock, ActionUnlock, ActionWipe:
	default:
		return Command{}, errors.New("action: lock | unlock | wipe")
	}
	if d.Wiped {
		return Command{}, errors.New("device was wiped")
	}
	// A newer lock/unlock replaces a queued one; a queued wipe stays.
	d.Pending = slices.DeleteFunc(d.Pending, func(c Command) bool { return c.Action != ActionWipe })
	c := Command{ID: "cmd-" + NewToken()[:12], Action: action, Message: message, Issued: time.Now().UTC(), By: by}
	d.Pending = append(d.Pending, c)
	return c, st.saveLocked()
}

// Get returns a copy of one device.
func (st *Store) Get(id string) (Device, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	d := st.s.Devices[id]
	if d == nil {
		return Device{}, false
	}
	c := *d
	c.TokenHash = ""
	return c, true
}
