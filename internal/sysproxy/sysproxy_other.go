//go:build !windows

package sysproxy

import (
	"sync"
)

type State struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Server    string `json:"server"`
	Bypass    string `json:"bypass"`
}

var (
	mu    sync.Mutex
	state = State{Supported: false}
)

func Get() State {
	mu.Lock()
	defer mu.Unlock()
	return state
}

func Enable(server, bypass string) error {
	mu.Lock()
	state = State{Supported: false, Enabled: true, Server: server, Bypass: bypass}
	mu.Unlock()
	return nil
}

func Disable() error {
	mu.Lock()
	state.Enabled = false
	mu.Unlock()
	return nil
}
