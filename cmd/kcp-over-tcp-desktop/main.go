package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"kcp-over-tcp-desktop/internal/app"
	"kcp-over-tcp-desktop/internal/platform"
	"kcp-over-tcp-desktop/internal/webui"
)

var (
	version = "v0.1.0"
)

func main() {
	dataDir := flag.String("data-dir", platform.DefaultDataDir(), "desktop data/config directory")
	listen := flag.String("listen", "127.0.0.1:18082", "management UI HTTP listen address")
	silent := flag.Bool("silent", false, "start silently in system tray")
	noOpen := flag.Bool("no-open", false, "do not open UI window on startup")
	flag.Parse()

	absDir, err := filepath.Abs(*dataDir)
	if err == nil {
		*dataDir = absDir
	}

	ctrl, err := app.New(*dataDir, *listen, "kcp-over-tcp-desktop "+version)
	if err != nil {
		log.Fatalf("init desktop controller failed: %v", err)
	}
	srv, err := webui.NewServer(ctrl, *listen)
	if err != nil {
		log.Fatalf("init web UI failed: %v", err)
	}

	release, exists := acquireSingleInstance(srv.URL())
	if exists {
		return
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		_ = platform.OpenBrowserApp(srv.URL())
		log.Printf("start web UI on %s failed: %v", *listen, err)
		os.Exit(1)
	}
	defer srv.Close()
	defer ctrl.StopAll()

	ctrl.Logs.Add("desktop", fmt.Sprintf("desktop UI ready at %s (data=%s)", srv.URL(), *dataDir))
	log.Printf("kcp-over-tcp-desktop ready at %s", srv.URL())

	if ctrl.Settings().AutoStartCore {
		if err := ctrl.StartAll(); err != nil {
			ctrl.Logs.Add("desktop", "WARNING: auto-start core: "+err.Error())
		}
	}

	if !*silent && !*noOpen {
		go func() {
			time.Sleep(150 * time.Millisecond)
			_ = platform.OpenBrowserApp(srv.URL())
		}()
	}

	runEventLoop(ctx, cancel, srv.URL(), *listen, ctrl)
}
