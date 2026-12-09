package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/jchv/go-webview2"

	"adviceportmap/internal/server"
)

func main() {
	browserMode := flag.Bool("browser", false, "Open in default web browser instead of native desktop window")
	debugMode := flag.Bool("debug", false, "Enable WebView2 developer tools")
	flag.Parse()

	appSrv := server.NewAppServer()
	url, httpSrv, err := appSrv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start local server: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	if !*browserMode && runtime.GOOS == "windows" {
		if launchNativeWindow(appSrv, url, *debugMode) {
			return
		}
	}

	// Fallback: open in user's default browser and wait for interrupt
	openBrowser(url)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
}

func launchNativeWindow(appSrv *server.AppServer, url string, debug bool) bool {
	// Store WebView2 cache in %LOCALAPPDATA%\PortMapStudio so the portable .exe folder stays spotless!
	dataDir := filepath.Join(os.TempDir(), "PortMapStudio-WebView2")
	if localApp, err := os.UserCacheDir(); err == nil && localApp != "" {
		dataDir = filepath.Join(localApp, "PortMapStudio", "WebView2")
	}
	_ = os.MkdirAll(dataDir, 0755)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     debug,
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "PortMap Studio — Switch & Network Mapper",
			Width:  1380,
			Height: 880,
			IconId: 1,
			Center: true,
		},
	})
	if w == nil {
		return false
	}
	defer w.Destroy()

	appSrv.SetOwnerWindow(uintptr(w.Window()))
	w.SetSize(1380, 880, webview2.HintNone)
	w.Navigate(url)
	w.Run()
	return true
}

func openBrowser(url string) {
	cmd := exec.Command("cmd", "/c", "start", "", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}
