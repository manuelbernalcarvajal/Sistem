package protocol

import "time"

// TelemetryReport represents the periodic status payload sent by sistem-agent
// to api.<panel-domain> every minute.
type TelemetryReport struct {
	MachineID      string    `json:"machine_id"`
	Hostname       string    `json:"hostname"`
	OS             string    `json:"os"`
	Arch           string    `json:"arch"`
	AgentVersion   string    `json:"agent_version"`
	Timestamp      time.Time `json:"timestamp"`
	UptimeSeconds  uint64    `json:"uptime_seconds"`
	CPUUsagePct    float64   `json:"cpu_usage_pct"`
	LoadAvg1       float64   `json:"load_avg_1"`
	LoadAvg5       float64   `json:"load_avg_5"`
	LoadAvg15      float64   `json:"load_avg_15"`
	RAMTotalBytes  uint64    `json:"ram_total_bytes"`
	RAMUsableBytes uint64    `json:"ram_usable_bytes"`
	DiskTotalBytes uint64    `json:"disk_total_bytes"`
	DiskUsableBytes uint64   `json:"disk_usable_bytes"`
	Timezone       string    `json:"timezone"`
	PendingUpdates int       `json:"pending_updates"`
	NextUpdateAt   time.Time `json:"next_update_at"`
	LastUpdateAt   *time.Time `json:"last_update_at,omitempty"`
	LastUpdateStatus string   `json:"last_update_status,omitempty"`
}

// NodeStatus is the view model served by the status panel dashboard.
type NodeStatus struct {
	KeyID            string     `json:"key_id"`
	Name             string     `json:"name"`
	Online           bool       `json:"online"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	Report           TelemetryReport `json:"report"`
}
