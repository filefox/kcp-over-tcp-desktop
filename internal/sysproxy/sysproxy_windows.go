//go:build windows

package sysproxy

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey            = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetOptionSettingsChanged  = 39
	internetOptionRefresh          = 37
)

var (
	wininet                  = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
)

func notifyWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

// State describes the current OS system proxy configuration.
type State struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Server    string `json:"server"`
	Bypass    string `json:"bypass"`
}

// Get reads the current Windows HKCU Internet Settings proxy state.
func Get() State {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return State{Supported: true}
	}
	defer k.Close()
	en, _, _ := k.GetIntegerValue("ProxyEnable")
	srv, _, _ := k.GetStringValue("ProxyServer")
	ov, _, _ := k.GetStringValue("ProxyOverride")
	return State{
		Supported: true,
		Enabled:   en != 0,
		Server:    srv,
		Bypass:    ov,
	}
}

// Enable sets the Windows system HTTP/HTTPS proxy to server (e.g. "127.0.0.1:7897").
func Enable(server, bypass string) error {
	server = strings.TrimSpace(server)
	if server == "" {
		return fmt.Errorf("proxy server address is empty")
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open registry key failed: %w", err)
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", server); err != nil {
		return err
	}
	if strings.TrimSpace(bypass) != "" {
		if err := k.SetStringValue("ProxyOverride", bypass); err != nil {
			return err
		}
	}
	notifyWinINet()
	return nil
}

// Disable turns off the Windows system proxy.
func Disable() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	notifyWinINet()
	return nil
}
