package telemetry

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type SystemMetrics struct {
	MachineID       string
	Hostname        string
	OS              string
	Arch            string
	UptimeSeconds   uint64
	CPUUsagePct     float64
	LoadAvg1        float64
	LoadAvg5        float64
	LoadAvg15       float64
	RAMTotalBytes   uint64
	RAMUsableBytes  uint64
	DiskTotalBytes  uint64
	DiskUsableBytes uint64
}

func Collect() SystemMetrics {
	m := SystemMetrics{
		Arch: runtime.GOARCH,
	}
	if h, err := os.Hostname(); err == nil {
		m.Hostname = h
	} else {
		m.Hostname = "unknown"
	}
	m.MachineID = readMachineID(m.Hostname)
	m.OS = readOSRelease()
	m.UptimeSeconds = readUptime()
	m.LoadAvg1, m.LoadAvg5, m.LoadAvg15 = readLoadAvg()
	m.RAMTotalBytes, m.RAMUsableBytes = readMemInfo()
	m.DiskTotalBytes, m.DiskUsableBytes = readDiskStats("/")
	m.CPUUsagePct = readCPUUsage(250 * time.Millisecond)
	return m
}

func readMachineID(fallback string) string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if data, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(data))
			if s != "" {
				return s
			}
		}
	}
	return fallback
}

func readOSRelease() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			val := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(val, `"`)
		}
	}
	return runtime.GOOS
}

func readUptime() uint64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || f < 0 {
		return 0
	}
	return uint64(f)
}

func readLoadAvg() (float64, float64, float64) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}

func readMemInfo() (totalBytes uint64, usableBytes uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()

	var memTotalKB, memAvailKB, memFreeKB uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
		case "MemFree:":
			memFreeKB = val
		}
	}
	if memAvailKB == 0 {
		memAvailKB = memFreeKB
	}
	return memTotalKB * 1024, memAvailKB * 1024
}

func readDiskStats(path string) (totalBytes uint64, usableBytes uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	return st.Blocks * bsize, st.Bavail * bsize
}

func readCPUTimes() (idle, total uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	return idle, total, true
}

func readCPUUsage(sample time.Duration) float64 {
	idle1, total1, ok1 := readCPUTimes()
	if !ok1 {
		return 0
	}
	time.Sleep(sample)
	idle2, total2, ok2 := readCPUTimes()
	if !ok2 || total2 <= total1 {
		return 0
	}
	totalDelta := float64(total2 - total1)
	idleDelta := float64(idle2 - idle1)
	usage := (1.0 - idleDelta/totalDelta) * 100.0
	if usage < 0 {
		return 0
	}
	if usage > 100 {
		return 100
	}
	val, _ := strconv.ParseFloat(fmt.Sprintf("%.1f", usage), 64)
	return val
}
