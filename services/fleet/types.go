// Package fleet is the update and management protocol between Enclave OS
// boxes (enclave-fleet-agent) and the control plane (enclave-fleetd). The
// same control plane runs hosted by us or on a client's site; air-gapped
// boxes read the same Desired document from a signed offline bundle instead.
package fleet

import (
	"crypto/sha256"
	"encoding/binary"
	"time"
)

// Heartbeat is what a box reports every few minutes.
type Heartbeat struct {
	DeviceID     string            `json:"device_id"`
	Hostname     string            `json:"hostname"`
	Client       string            `json:"client"`
	BootedImage  string            `json:"booted_image"`  // image ref the box is running
	BootedDigest string            `json:"booted_digest"` // its digest
	StagedImage  string            `json:"staged_image,omitempty"`
	Hardware     map[string]string `json:"hardware"` // from /run/enclave/hardware.env
	FailedUnits  []string          `json:"failed_units"`
	Services     map[string]string `json:"services"`  // unit -> active state
	AuditSeq     uint64            `json:"audit_seq"` // last audit entry shipped
	AgentVersion string            `json:"agent_version"`
	Time         time.Time         `json:"time"`
}

// Desired is what the control plane wants a box to run.
type Desired struct {
	Image        string `json:"image"`                   // e.g. ghcr.io/acme/enclave-os-client-acme@sha256:...
	Channel      string `json:"channel"`                 // stable | candidate | edge
	WindowStart  string `json:"window_start,omitempty"`  // "02:00" local time; empty = any time
	WindowEnd    string `json:"window_end,omitempty"`    // "05:00"
	RebootPolicy string `json:"reboot_policy,omitempty"` // "window" (default) | "never" | "now"
}

// Channel holds one release track. A rollout reaches devices in waves:
// a device is in the rollout once its bucket is below Percent.
type Channel struct {
	Name          string `json:"name"`
	Image         string `json:"image"`
	PreviousImage string `json:"previous_image,omitempty"`
	Percent       int    `json:"percent"` // 0-100
}

// Bucket places a device in 0..99, stable for the device's lifetime.
func Bucket(deviceID string) int {
	s := sha256.Sum256([]byte(deviceID))
	return int(binary.BigEndian.Uint32(s[:4]) % 100)
}

// ImageFor resolves the image a device should run on this channel.
func (c Channel) ImageFor(deviceID string) string {
	if c.Percent >= 100 || c.PreviousImage == "" || Bucket(deviceID) < c.Percent {
		return c.Image
	}
	return c.PreviousImage
}

// InWindow reports whether t (local clock) falls in [start, end), handling
// windows that cross midnight. An empty window always matches.
func InWindow(t time.Time, start, end string) bool {
	if start == "" || end == "" {
		return true
	}
	s, err1 := time.Parse("15:04", start)
	e, err2 := time.Parse("15:04", end)
	if err1 != nil || err2 != nil {
		return false
	}
	m := t.Hour()*60 + t.Minute()
	sm, em := s.Hour()*60+s.Minute(), e.Hour()*60+e.Minute()
	if sm <= em {
		return m >= sm && m < em
	}
	return m >= sm || m < em
}
