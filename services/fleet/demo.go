package fleet

import (
	"time"
)

// SeedDemo fills an empty store with made-up machines, for screenshots and
// trying the dashboard. Never used by a real control plane.
func (st *Store) SeedDemo(now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.s.Channels["stable"] = &Channel{Name: "stable", Image: "ghcr.io/suspiciousmans/enclave-os-client-northside:2026-11-28", PreviousImage: "ghcr.io/suspiciousmans/enclave-os-client-northside:2026-11-14", Percent: 50}
	type box struct {
		id, host, client string
		load             float64
		cpus             int
		mem, avail       int64
		disk, free       float64
		temp             float64
		gpu              *GPUHealth
		model            string
		failed           []string
		seen             time.Duration
		locked           string
		staged           bool
		policy           PolicySum
	}
	hip := func(p, t int, f ...string) PolicySum {
		return PolicySum{Pack: "hipaa-lockdown", Passed: p, Total: t, Failed: f}
	}
	boxes := []box{
		{"dev-3f2a91c04b7e", "front-desk", "northside", 0.8, 16, 65536, 41200, 1863, 1210, 54, &GPUHealth{"NVIDIA RTX 4090", 24564, 21100, 61, 34}, "qwen2.5-32b-instruct-q4_k_m.gguf", nil, 2 * time.Minute, "", true, hip(12, 12)},
		{"dev-a81c22d9e013", "records-room", "northside", 3.9, 8, 32768, 2100, 931, 61, 72, &GPUHealth{"NVIDIA RTX 4060", 8188, 6900, 70, 88}, "qwen2.5-7b-instruct-q4_k_m.gguf", []string{"enclave-backup.service"}, 4 * time.Minute, "", false, hip(11, 12, "backup")},
		{"dev-77d0e5b6c2f1", "exam-2", "northside", 0, 8, 16384, 9000, 476, 300, 0, nil, "", nil, 3 * 24 * time.Hour, "", false, hip(12, 12)},
		{"dev-c4419ab03d55", "billing-laptop", "northside", 0.1, 8, 16384, 12000, 476, 380, 45, nil, "", nil, 3 * time.Minute, "Reported stolen 2026-11-27. Call IT on 555-0100.", false, hip(12, 12)},
		{"dev-19e8f70a6b2c", "partner-office", "harbor-law", 1.2, 32, 131072, 70000, 3726, 2900, 58, &GPUHealth{"AMD Radeon PRO W7900", 49136, 44800, 66, 21}, "Llama-3.3-70B-Instruct-Q4_K_M.gguf", nil, 1 * time.Minute, "", false, PolicySum{Pack: "baseline", Passed: 2, Total: 2}},
		{"dev-5b03e1d8a9f4", "intake-1", "harbor-law", 0.4, 12, 65536, 50000, 931, 880, 49, nil, "qwen2.5-14b-instruct-q4_k_m.gguf", nil, 90 * time.Second, "", false, PolicySum{Pack: "baseline", Passed: 2, Total: 2}},
	}
	for i, b := range boxes {
		h := &Health{UptimeSec: int64(86400*(i+2) + 3600*i), CPUs: b.cpus, Load1: b.load, MemTotalMB: b.mem, MemAvailMB: b.avail, DiskTotalGB: b.disk, DiskFreeGB: b.free,
			TempC: b.temp, GatewayOK: true, ModelOK: b.model != "", Model: b.model, LastBackup: now.Add(-time.Duration(6+i) * time.Hour)}
		if b.gpu != nil {
			h.GPUs = []GPUHealth{*b.gpu}
		}
		pol := b.policy
		h.Policy = &pol
		accel := "cpu"
		if b.gpu != nil {
			accel = map[bool]string{true: "cuda", false: "rocm"}[b.gpu.Name[:6] == "NVIDIA"]
		}
		d := &Device{ID: b.id, Client: b.client, Channel: "stable", Enrolled: now.Add(-time.Duration(30+i*7) * 24 * time.Hour), LastSeen: now.Add(-b.seen), AuditCount: uint64(1200 + 731*i)}
		d.Last = Heartbeat{DeviceID: b.id, Hostname: b.host, Client: b.client, BootedImage: "ghcr.io/suspiciousmans/enclave-os-client-" + b.client + ":2026-11-14",
			Hardware: map[string]string{"ENCLAVE_ACCEL": accel}, FailedUnits: b.failed, Health: h, AgentVersion: "0.2.0", Time: d.LastSeen,
			Services: map[string]string{"enclave-gateway": "active", "enclave-hwdetect": "active", "enclave-health": "inactive"}}
		if b.staged {
			d.Last.StagedImage = st.s.Channels["stable"].Image
		}
		if b.locked != "" {
			d.Last.Locked, d.Last.LockReason = true, b.locked
			d.CommandLog = []CommandResult{{ID: "cmd-1a2b3c4d5e6f", Action: ActionLock, OK: true, Time: now.Add(-26 * time.Hour)}}
		}
		for j := 0; j < historyLen; j += 3 {
			t := now.Add(-time.Duration(historyLen-j) * 5 * time.Minute)
			wave := float64((j*7+i*13)%40) / 40
			hh := *h
			hh.Load1 = b.load * (0.4 + wave*1.2)
			hh.MemAvailMB = b.avail + int64(float64(b.mem-b.avail)*0.3*(1-wave))
			if len(hh.GPUs) > 0 {
				g := hh.GPUs[0]
				g.VRAMUsedMB = int64(float64(g.VRAMUsedMB) * (0.85 + 0.15*wave))
				hh.GPUs = []GPUHealth{g}
			}
			d.History = append(d.History, hh.Sample(t, 0))
		}
		st.s.Devices[d.ID] = d
	}
	st.s.Window = [2]string{"02:00", "05:00"}
	st.saveLocked()
}
