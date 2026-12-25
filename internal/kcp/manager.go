package kcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"kcp-over-tcp-desktop/internal/config"
	"kcp-over-tcp-desktop/internal/platform"
)

const (
	StateStopped  = "stopped"
	StateStarting = "starting"
	StateRunning  = "running"
	StateError    = "error"
)

var semverRe = regexp.MustCompile(`v(\d+)\.(\d+)\.(\d+)`)

type Status struct {
	State              string `json:"state"`
	Error              string `json:"error,omitempty"`
	PID                int    `json:"pid,omitempty"`
	BinaryPath         string `json:"binary_path"`
	Found              bool   `json:"found"`
	Version            string `json:"version,omitempty"`
	VersionTag         string `json:"version_tag,omitempty"`
	RecommendedVersion string `json:"recommended_version"`
	UpdateRecommended  bool   `json:"update_recommended"`
}

// Manager supervises the kcp-over-tcp client executable.
type Manager struct {
	dataDir string
	logs    *config.LogBuffer

	mu         sync.RWMutex
	state      string
	lastErr    string
	cmd        *exec.Cmd
	doneCh     chan struct{}
	pid        int
	binPath    string
	version    string
	versionTag string
	verCacheMu sync.Mutex
	verPath    string
	verMtime   int64
	verSize    int64
	opMu       sync.Mutex
}

func NewManager(dataDir string, logs *config.LogBuffer) *Manager {
	return &Manager{
		dataDir: dataDir,
		logs:    logs,
		state:   StateStopped,
	}
}

// ExtractVersionTag extracts a vMAJOR.MINOR.PATCH tag from `kcp-over-tcp --version` output.
func ExtractVersionTag(raw string) string {
	m := semverRe.FindString(raw)
	return m
}

func parseSemver(v string) (int, int, int, bool) {
	m := semverRe.FindStringSubmatch(v)
	if len(m) != 4 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

// IsOlderVersion returns true when both cur and want contain semver tags and cur < want.
func IsOlderVersion(cur, want string) bool {
	cMaj, cMin, cPat, ok1 := parseSemver(cur)
	wMaj, wMin, wPat, ok2 := parseSemver(want)
	if !ok1 || !ok2 {
		return false
	}
	if cMaj != wMaj {
		return cMaj < wMaj
	}
	if cMin != wMin {
		return cMin < wMin
	}
	return cPat < wPat
}

func (m *Manager) FindBinary(override string) string {
	if strings.TrimSpace(override) != "" {
		if fi, err := os.Stat(strings.TrimSpace(override)); err == nil && !fi.IsDir() {
			return strings.TrimSpace(override)
		}
		return ""
	}
	names := []string{"kcp-over-tcp"}
	if runtime.GOOS == "windows" {
		names = []string{"kcp-over-tcp.exe", "kcp-over-tcp-windows-amd64.exe"}
	}
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		dirs = append(dirs, d, filepath.Join(d, "bin"))
	}
	dirs = append(dirs, filepath.Join(m.dataDir, "bin"), m.dataDir)
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		dirs = append(dirs, filepath.Join(pd, "kcp-over-tcp"))
	}
	for _, d := range dirs {
		for _, n := range names {
			cand := filepath.Join(d, n)
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				return cand
			}
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

func (m *Manager) probeVersion(bin string) (string, string) {
	if bin == "" {
		return "", ""
	}
	fi, err := os.Stat(bin)
	if err != nil || fi.IsDir() {
		return "", ""
	}
	mtime := fi.ModTime().UnixNano()
	size := fi.Size()

	m.verCacheMu.Lock()
	defer m.verCacheMu.Unlock()
	if m.verPath == bin && m.verMtime == mtime && m.verSize == size && m.version != "" {
		return m.version, m.versionTag
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--version")
	platform.HideCmdWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", ""
	}
	ver := strings.TrimSpace(string(out))
	tag := ExtractVersionTag(ver)
	m.verPath = bin
	m.verMtime = mtime
	m.verSize = size
	m.mu.Lock()
	m.version = ver
	m.versionTag = tag
	m.mu.Unlock()
	return ver, tag
}

func (m *Manager) Status(overridePath string) Status {
	m.mu.RLock()
	st := Status{
		State:              m.state,
		Error:              m.lastErr,
		PID:                m.pid,
		BinaryPath:         m.binPath,
		Version:            m.version,
		VersionTag:         m.versionTag,
		RecommendedVersion: config.RecommendedCoreVersion,
	}
	m.mu.RUnlock()

	resolved := m.FindBinary(overridePath)
	if st.State != StateRunning && st.State != StateStarting {
		st.BinaryPath = resolved
	} else if st.BinaryPath == "" {
		st.BinaryPath = resolved
	}
	if st.BinaryPath != "" {
		if _, err := os.Stat(st.BinaryPath); err == nil {
			st.Found = true
			ver, tag := m.probeVersion(st.BinaryPath)
			if ver != "" {
				st.Version = ver
				st.VersionTag = tag
			}
		}
	}
	if st.VersionTag != "" {
		st.UpdateRecommended = IsOlderVersion(st.VersionTag, config.RecommendedCoreVersion)
	}
	return st
}

func (m *Manager) Start(ds config.DesktopSettings) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.RLock()
	cur := m.state
	m.mu.RUnlock()
	if cur == StateRunning || cur == StateStarting {
		return nil
	}
	bin := m.FindBinary(ds.KCPBinaryPath)
	if bin == "" {
		err := errors.New("未找到 kcp-over-tcp.exe，请将其放在程序目录或在设置中指定路径")
		m.mu.Lock()
		m.state = StateError
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	cfg, _, exists, err := config.LoadKCPConfig(ds.KCPConfigPath)
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("尚未创建 client.yaml，请先添加至少一个节点")
	}
	if err := cfg.Validate(true); err != nil {
		m.mu.Lock()
		m.state = StateError
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	ver, tag := m.probeVersion(bin)
	fwBack := "auto"
	if runtime.GOOS == "windows" {
		fwBack = "netsh"
	}
	cmd := exec.Command(bin, "client", "-c", ds.KCPConfigPath, "--auto-firewall", "--firewall-backend", fwBack, "--stats-interval", "30s")
	platform.HideCmdWindow(cmd)
	w := m.logs.Writer("kcp")
	cmd.Stdout = w
	cmd.Stderr = w

	m.mu.Lock()
	m.state = StateStarting
	m.lastErr = ""
	m.binPath = bin
	if ver != "" {
		m.version = ver
		m.versionTag = tag
	}
	m.mu.Unlock()

	if err := cmd.Start(); err != nil {
		m.mu.Lock()
		m.state = StateError
		m.lastErr = err.Error()
		m.mu.Unlock()
		m.logs.Add("kcp", "failed to start: "+err.Error())
		return err
	}
	done := make(chan struct{})
	m.mu.Lock()
	m.cmd = cmd
	m.doneCh = done
	m.pid = cmd.Process.Pid
	m.state = StateRunning
	m.mu.Unlock()
	if tag != "" {
		m.logs.Add("kcp", fmt.Sprintf("started %s %s (PID=%d)", bin, tag, cmd.Process.Pid))
	} else {
		m.logs.Add("kcp", fmt.Sprintf("started %s (PID=%d)", bin, cmd.Process.Pid))
	}

	go func(c *exec.Cmd, ch chan struct{}) {
		defer close(ch)
		err := c.Wait()
		m.mu.Lock()
		if m.cmd == c {
			m.cmd = nil
			m.doneCh = nil
			m.pid = 0
			if err != nil && m.state != StateStopped {
				m.state = StateError
				m.lastErr = err.Error()
				m.logs.Add("kcp", "exited with error: "+err.Error())
			} else {
				m.state = StateStopped
				m.logs.Add("kcp", "stopped")
			}
		}
		m.mu.Unlock()
	}(cmd, done)

	// Detect immediate startup crash (e.g. missing Npcap, invalid config, port conflict).
	select {
	case <-done:
		m.mu.RLock()
		errMsg := m.lastErr
		m.mu.RUnlock()
		if errMsg == "" {
			errMsg = "kcp-over-tcp 启动后立即退出，请查看实时日志"
		}
		return errors.New(errMsg)
	case <-time.After(350 * time.Millisecond):
		return nil
	}
}

func (m *Manager) Stop() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	c := m.cmd
	done := m.doneCh
	m.state = StateStopped
	m.cmd = nil
	m.doneCh = nil
	m.pid = 0
	m.mu.Unlock()
	if c == nil || c.Process == nil {
		return nil
	}

	graceful := false
	if platform.SignalTerminate(c.Process) && done != nil {
		select {
		case <-done:
			graceful = true
		case <-time.After(2500 * time.Millisecond):
		}
	}
	if !graceful {
		_ = c.Process.Kill()
		if done != nil {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		} else {
			_, _ = c.Process.Wait()
		}
		platform.CleanupFirewallRules()
	}
	return nil
}

func (m *Manager) Restart(ds config.DesktopSettings) error {
	_ = m.Stop()
	time.Sleep(250 * time.Millisecond)
	return m.Start(ds)
}
