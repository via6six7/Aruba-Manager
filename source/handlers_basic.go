package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"
)

func (a *App) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	hostname, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]any{
		"installer_version": version,
		"commit":            commit,
		"product_release":   appRelease,
		"session":           a.sessionToken,
		"platform":          map[string]string{"os": runtime.GOOS, "arch": runtime.GOARCH, "hostname": hostname},
		"paths":             map[string]string{"cache": a.cacheDir, "logs": a.logDir},
		"ubuntu":            map[string]string{"release": "24.04 LTS", "serial": ubuntuReleaseSerial, "image": ubuntuImageName, "url": ubuntuImageURL, "sha256": ubuntuImageSHA256},
		"requirements":      map[string]any{"supported": runtime.GOOS == "windows" || os.Getenv("ARUBA_INSTALLER_ALLOW_NONWINDOWS") == "1", "message": "No Python, Node.js, Docker Desktop, or Proxmox SDK is required on this Windows computer."},
	})
}

func (a *App) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, 500, fmt.Errorf("streaming unavailable"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := a.subscribeWithSnapshot()
	defer a.removeSubscriber(ch)
	raw, _ := json.Marshal(Event{Type: "connected", Message: "Installer event stream connected", Timestamp: time.Now().UTC().Format(time.RFC3339Nano)})
	fmt.Fprintf(w, "data: %s\n\n", raw)
	flusher.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			raw, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", raw)
			flusher.Flush()
		case <-tick.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func (a *App) handleQuit(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	a.mu.Lock()
	if a.lastResult != nil {
		a.lastResult.OneTimeApplicationPassword = ""
		a.lastResult.OneTimeLinuxPassword = ""
	}
	if a.pendingResult != nil {
		a.pendingResult.OneTimeApplicationPassword = ""
		a.pendingResult.OneTimeLinuxPassword = ""
	}
	a.lastResult = nil
	a.pendingResult = nil
	a.lastInstallEvent = Event{}
	prep := a.prepared
	running := a.install != nil && a.install.running
	a.mu.Unlock()
	if prep != nil && !running && !prep.CleanupComplete {
		_ = a.cleanupPrepared(r.Context(), prep)
	}
	a.mu.Lock()
	if a.adminSession != nil && a.adminSession.Client != nil {
		a.adminSession.Client.close()
	}
	a.adminSession = nil
	a.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
	a.shutdownSoon()
}
