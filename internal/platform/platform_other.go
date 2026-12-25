//go:build !windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

type EnvInfo struct {
	OS                 string `json:"os"`
	IsAdmin            bool   `json:"is_admin"`
	NpcapSupported     bool   `json:"npcap_supported"`
	NpcapInstalled     bool   `json:"npcap_installed"`
	NpcapPath          string `json:"npcap_path,omitempty"`
	FirewallServiceOK  bool   `json:"firewall_service_ok"`
	AutoStartSupported bool   `json:"autostart_supported"`
	AutoStartEnabled   bool   `json:"autostart_enabled"`
}

func DefaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil && d != "" {
		return filepath.Join(d, "kcp-over-tcp-desktop")
	}
	return "."
}

func HideCmdWindow(_ *exec.Cmd) {}

func IsAdmin() bool { return os.Geteuid() == 0 }

func DetectEnv() EnvInfo {
	return EnvInfo{
		OS:                 runtime.GOOS,
		IsAdmin:            IsAdmin(),
		NpcapSupported:     false,
		NpcapInstalled:     true,
		FirewallServiceOK:  true,
		AutoStartSupported: false,
	}
}

func SetAutoStart(_ bool, _, _ string) error {
	return errors.New("auto-start is supported on Windows only")
}

func OpenBrowserApp(rawURL string) error { return OpenURL(rawURL) }

func OpenURL(rawURL string) error {
	bin := "xdg-open"
	if runtime.GOOS == "darwin" {
		bin = "open"
	}
	return exec.Command(bin, rawURL).Start()
}

func OpenFolder(dir string) error {
	_ = os.MkdirAll(dir, 0755)
	return OpenURL(dir)
}

func CopyClipboard(_ string) {}

func RelaunchAsAdmin(_ []string) error {
	return errors.New("UAC elevation is supported on Windows only")
}

// SignalTerminate sends SIGTERM so kcp-over-tcp can cleanly remove firewall rules and flush FEC memory.
func SignalTerminate(p *os.Process) bool {
	if p == nil {
		return false
	}
	return p.Signal(syscall.SIGTERM) == nil
}

// CleanupFirewallRules is a no-op on non-Windows platforms where SIGTERM triggers native cleanup.
func CleanupFirewallRules() {}
