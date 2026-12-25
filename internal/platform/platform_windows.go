//go:build windows

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const autostartTaskName = "kcp-over-tcp-desktop"

var (
	shell32           = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = shell32.NewProc("ShellExecuteW")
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
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "kcp-over-tcp-desktop")
}

func HideCmdWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

func IsAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	m, err := windows.Token(0).IsMember(sid)
	return err == nil && m
}

func npcapDLLPath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "Npcap", "wpcap.dll")
}

func isServiceRunning(name string) bool {
	cmd := exec.Command("sc", "query", name)
	HideCmdWindow(cmd)
	out, err := cmd.Output()
	return err == nil && strings.Contains(strings.ToUpper(string(out)), "RUNNING")
}

func taskExists(name string) bool {
	cmd := exec.Command("schtasks", "/Query", "/TN", name)
	HideCmdWindow(cmd)
	return cmd.Run() == nil
}

func DetectEnv() EnvInfo {
	npcap := npcapDLLPath()
	_, err := os.Stat(npcap)
	return EnvInfo{
		OS:                 "windows",
		IsAdmin:            IsAdmin(),
		NpcapSupported:     true,
		NpcapInstalled:     err == nil,
		NpcapPath:          npcap,
		FirewallServiceOK:  isServiceRunning("mpssvc"),
		AutoStartSupported: true,
		AutoStartEnabled:   taskExists(autostartTaskName),
	}
}

func SetAutoStart(enabled bool, dataDir, uiListen string) error {
	if !enabled {
		if !taskExists(autostartTaskName) {
			return nil
		}
		cmd := exec.Command("schtasks", "/Delete", "/TN", autostartTaskName, "/F")
		HideCmdWindow(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("remove autostart task failed: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tr := fmt.Sprintf(`"%s" -data-dir "%s" -listen "%s" -silent`, exe, dataDir, uiListen)
	cmd := exec.Command("schtasks", "/Create", "/TN", autostartTaskName, "/TR", tr, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F")
	HideCmdWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("register autostart task failed (requires admin): %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func findBrowser() string {
	cands := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, p := range cands {
		if p != "" {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p
			}
		}
	}
	return ""
}

func OpenBrowserApp(rawURL string) error {
	if b := findBrowser(); b != "" {
		prof := filepath.Join(DefaultDataDir(), "ui-profile")
		cmd := exec.Command(b,
			"--app="+rawURL,
			"--window-size=1200,760",
			"--user-data-dir="+prof,
			"--no-first-run",
			"--no-default-browser-check",
			"--disable-translate",
			"--disable-features=Translate,msEdgeFirstRunExperience",
		)
		if err := cmd.Start(); err == nil {
			return nil
		}
	}
	return OpenURL(rawURL)
}

func OpenURL(rawURL string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	tgt, _ := syscall.UTF16PtrFromString(rawURL)
	ret, _, err := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(tgt)), 0, 0, windows.SW_SHOWNORMAL)
	if ret <= 32 {
		return fmt.Errorf("ShellExecuteW failed (%d): %v", ret, err)
	}
	return nil
}

func OpenFolder(dir string) error {
	_ = os.MkdirAll(dir, 0755)
	return exec.Command("explorer.exe", dir).Start()
}

func CopyClipboard(text string) {
	cmd := exec.Command("clip")
	HideCmdWindow(cmd)
	cmd.Stdin = strings.NewReader(text)
	_ = cmd.Run()
}

func RelaunchAsAdmin(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(quoted, " "))
	ret, _, err := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, windows.SW_SHOWNORMAL)
	if ret <= 32 {
		return fmt.Errorf("UAC elevation failed (%d): %v", ret, err)
	}
	return nil
}

// SignalTerminate is not reliably deliverable to hidden console children on Windows;
// Manager falls back to TerminateProcess followed by CleanupFirewallRules.
func SignalTerminate(_ *os.Process) bool {
	return false
}

// CleanupFirewallRules removes any stale kcp-over-tcp Windows Defender Firewall
// RST-suppression rules left behind when kcp-over-tcp.exe is terminated forcefully.
func CleanupFirewallRules() {
	ps := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
		`Get-NetFirewallRule -DisplayName 'kcp-over-tcp*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`,
	)
	HideCmdWindow(ps)
	if err := ps.Run(); err == nil {
		return
	}
	for _, name := range []string{"kcp-over-tcp-in", "kcp-over-tcp-out"} {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name)
		HideCmdWindow(cmd)
		_ = cmd.Run()
	}
}
