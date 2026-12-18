package protocol

import "time"

type OutageEvent struct {
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	DurationSec int64     `json:"duration_sec"`
}

// TelemetryReport represents the periodic status payload sent by sistem-agent
// to /api-v1/report every minute.
type TelemetryReport struct {
	MachineID         string       `json:"machine_id"`
	Hostname          string       `json:"hostname"`
	OS                string       `json:"os"`
	Arch              string       `json:"arch"`
	AgentVersion      string       `json:"agent_version"`
	Timestamp         time.Time    `json:"timestamp"`
	UptimeSeconds     uint64       `json:"uptime_seconds"`
	CPUUsagePct       float64      `json:"cpu_usage_pct"`
	LoadAvg1          float64      `json:"load_avg_1"`
	LoadAvg5          float64      `json:"load_avg_5"`
	LoadAvg15         float64      `json:"load_avg_15"`
	RAMTotalBytes     uint64       `json:"ram_total_bytes"`
	RAMUsableBytes    uint64       `json:"ram_usable_bytes"`
	DiskTotalBytes    uint64       `json:"disk_total_bytes"`
	DiskUsableBytes   uint64       `json:"disk_usable_bytes"`
	Timezone          string       `json:"timezone"`
	PendingUpdates    int          `json:"pending_updates"`
	NextUpdateAt      time.Time    `json:"next_update_at"`
	LastUpdateAt      *time.Time   `json:"last_update_at,omitempty"`
	LastUpdateStatus  string       `json:"last_update_status,omitempty"`
	RebootRequired    bool             `json:"reboot_required,omitempty"`
	RebootScheduledAt *time.Time       `json:"reboot_scheduled_at,omitempty"`
	AutoRebootEnabled bool             `json:"auto_reboot_enabled"`
	Updating          bool             `json:"updating,omitempty"`
	Outage            *OutageEvent     `json:"outage,omitempty"`
	BufferedSamples   []BufferedSample `json:"buffered_samples,omitempty"`
	Logs              []LogEntry       `json:"logs,omitempty"`
}

type BufferedSample struct {
	Timestamp time.Time `json:"ts"`
	RAMPct    int       `json:"ram_pct"`
	CPUPct    int       `json:"cpu_pct"`
	DiskPct   int       `json:"disk_pct"`
}

type LogEntry struct {
	Timestamp time.Time `json:"ts"`
	Source    string    `json:"source"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
}

// NodeStatus is the internal view model stored by the panel.
type NodeStatus struct {
	KeyID      string          `json:"key_id"`
	Name       string          `json:"name"`
	Online     bool            `json:"online"`
	LastSeenAt time.Time       `json:"last_seen_at"`
	Report     TelemetryReport `json:"report"`
}

// ScheduleRequest is sent by sistem-agent to /api-v1/schedule to coordinate
// update windows 30 minutes apart.
type ScheduleRequest struct {
	ProposedAt time.Time `json:"proposed_at"`
	Timezone   string    `json:"timezone"`
}

// ScheduleResponse is returned by sistem-panel after a 10-second race-free
// evaluation window.
type ScheduleResponse struct {
	Approved   bool      `json:"approved"`
	AssignedAt time.Time `json:"assigned_at"`
	Reason     string    `json:"reason,omitempty"`
}

type PackageItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type InventoryReport struct {
	DistroID  string        `json:"distro_id"`
	VersionID string        `json:"version_id"`
	Hash      string        `json:"hash"`
	Packages  []PackageItem `json:"packages"`
}

type ReportResponse struct {
	Status         string   `json:"status"`
	UrgentPackages []string `json:"urgent_packages,omitempty"`
}
