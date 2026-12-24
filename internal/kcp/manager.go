package kcp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

type Status struct {
	State      string `json:"state"`
	Error      string `json:"error,omitempty"`
	PID        int    `json:"pid,omitempty"`
	BinaryPath string `json:"binary_path"`
	Found      bool   `json:"found"`
	Version    string `json:"version,omitempty"`
}

// Manager supervises the kcp-over-tcp client executable.
type Manager struct {
	dataDir string
	logs    *config.LogBuffer

	mu      sync.RWMutex
	state   string
	lastErr string
	cmd     *exec.Cmd
	pid     int
	binPath string
	version string
	opMu    sync.Mutex
}

func NewManager(dataDir string, logs *config.LogBuffer) *Manager {
	return &Manager{
		dataDir: dataDir,
		logs:    logs,
		state:   StateStopped,
	}
}

func (m *Manager) FindBinary(override string) string {
	if override != "" {
		if fi, err := os.Stat(override); err == nil && !fi.IsDir() {
			return override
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

func (m *Manager) Status(overridePath string) Status {
	m.mu.RLock()
	st := Status{
		State:      m.state,
		Error:      m.lastErr,
		PID:        m.pid,
		BinaryPath: m.binPath,
		Version:    m.version,
	}
	m.mu.RUnlock()
	if st.BinaryPath == "" {
		st.BinaryPath = m.FindBinary(overridePath)
	}
	if st.BinaryPath != "" {
		if _, err := os.Stat(st.BinaryPath); err == nil {
			st.Found = true
		}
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
	m.mu.Unlock()

	if err := cmd.Start(); err != nil {
		m.mu.Lock()
		m.state = StateError
		m.lastErr = err.Error()
		m.mu.Unlock()
		m.logs.Add("kcp", "failed to start: "+err.Error())
		return err
	}
	m.mu.Lock()
	m.cmd = cmd
	m.pid = cmd.Process.Pid
	m.state = StateRunning
	m.mu.Unlock()
	m.logs.Add("kcp", fmt.Sprintf("started %s (PID=%d)", bin, cmd.Process.Pid))

	go func(c *exec.Cmd, b string) {
		if out, err := exec.Command(b, "--version").Output(); err == nil {
			m.mu.Lock()
			m.version = strings.TrimSpace(string(out))
			m.mu.Unlock()
		}
		err := c.Wait()
		m.mu.Lock()
		if m.cmd == c {
			m.cmd = nil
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
	}(cmd, bin)

	time.Sleep(300 * time.Millisecond)
	return nil
}

func (m *Manager) Stop() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	c := m.cmd
	m.state = StateStopped
	m.cmd = nil
	m.pid = 0
	m.mu.Unlock()
	if c == nil || c.Process == nil {
		return nil
	}
	_ = c.Process.Kill()
	_, _ = c.Process.Wait()
	return nil
}

func (m *Manager) Restart(ds config.DesktopSettings) error {
	_ = m.Stop()
	time.Sleep(250 * time.Millisecond)
	return m.Start(ds)
}
