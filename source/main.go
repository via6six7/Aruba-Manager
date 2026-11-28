package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	version = "0.1.4.14-alpha.1"
	commit  = "development"
)

const (
	appRelease          = "0.1.4.5"
	ubuntuReleaseSerial = "20261017"
	ubuntuImageName     = "ubuntu-24.04-server-cloudimg-amd64.img"
	ubuntuImageURL      = "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img"
	ubuntuImageSHA256   = "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94"
	firstBootTimeout    = 120 * time.Minute
)

//go:embed assets/*
var embeddedFiles embed.FS

type Event struct {
	Type      string  `json:"type"`
	Phase     string  `json:"phase,omitempty"`
	Level     string  `json:"level,omitempty"`
	Message   string  `json:"message,omitempty"`
	Current   int64   `json:"current,omitempty"`
	Total     int64   `json:"total,omitempty"`
	Percent   float64 `json:"percent,omitempty"`
	Data      any     `json:"data,omitempty"`
	Timestamp string  `json:"timestamp"`
}

type App struct {
	sessionToken string
	prefix       string
	cacheDir     string
	logDir       string
	tempDir      string
	appSourceDir string
	listener     net.Listener
	server       *http.Server

	mu               sync.Mutex
	subscribers      map[chan Event]struct{}
	install          *installProcess
	lastResult       *InstallResult
	pendingResult    *InstallResult
	lastInstallEvent Event
	adminSession     *adminSession
	prepared         *preparedEnvironment
	shuttingDown     bool

	// Test hooks are nil in production. They allow the regression suite to run
	// the complete deployment state machine without contacting Canonical or a
	// real VM.
	downloadImageFn      func(context.Context) (string, error)
	waitForApplicationFn func(context.Context, string, int, string, string, time.Duration, func(string)) error
}

type installProcess struct {
	cancel    context.CancelFunc
	running   bool
	startedAt time.Time
}

func newApp() (*App, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = filepath.Join(os.TempDir(), "ArubaManagerBootstrap")
	} else {
		base = filepath.Join(base, "ArubaManager", "BootstrapInstaller")
	}
	cacheDir := filepath.Join(base, "Cache")
	logDir := filepath.Join(base, "Logs")
	tempDir := filepath.Join(base, "Temp")
	for _, d := range []string{cacheDir, logDir, tempDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", d, err)
		}
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(b)
	appSourceDir, err := locateAppSource()
	if err != nil {
		return nil, err
	}
	return &App{sessionToken: token, prefix: "/w/" + token, cacheDir: cacheDir, logDir: logDir, tempDir: tempDir, appSourceDir: appSourceDir, subscribers: make(map[chan Event]struct{})}, nil
}

func (a *App) publish(ev Event) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if ev.Type == "progress" || ev.Type == "failed" {
		a.lastInstallEvent = ev
	}
	for ch := range a.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (a *App) addSubscriber() chan Event {
	ch := make(chan Event, 128)
	a.mu.Lock()
	a.subscribers[ch] = struct{}{}
	a.mu.Unlock()
	return ch
}

// Register and capture state under the same lock so reconnecting clients see
// the snapshot before any later live event. Credentials stay in process memory.
func (a *App) subscribeWithSnapshot() chan Event {
	ch := make(chan Event, 128)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.subscribers[ch] = struct{}{}
	if a.install == nil && a.pendingResult == nil && a.lastResult == nil {
		return ch
	}
	var result *InstallResult
	if a.lastResult != nil {
		copy := *a.lastResult
		copy.Notes = append([]string(nil), copy.Notes...)
		result = &copy
	} else if a.pendingResult != nil {
		copy := *a.pendingResult
		copy.Notes = append([]string(nil), copy.Notes...)
		result = &copy
	}
	ch <- Event{Type: "snapshot", Data: map[string]any{
		"running": a.install != nil && a.install.running,
		"result":  result,
		"event":   a.lastInstallEvent,
	}, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	return ch
}
func (a *App) removeSubscriber(ch chan Event) {
	a.mu.Lock()
	delete(a.subscribers, ch)
	close(ch)
	a.mu.Unlock()
}

func (a *App) routes() (http.Handler, error) {
	mux := http.NewServeMux()
	assets, err := fs.Sub(embeddedFiles, "assets")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(assets))
	mux.HandleFunc(a.prefix+"/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == a.prefix+"/" {
			raw, e := fs.ReadFile(assets, "index.html")
			if e != nil {
				http.Error(w, "UI unavailable", 500)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(raw)
			return
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, a.prefix)
		fileServer.ServeHTTP(w, r)
	})
	mux.HandleFunc(a.prefix+"/api/bootstrap", a.handleBootstrap)
	mux.HandleFunc(a.prefix+"/api/events", a.handleEvents)
	mux.HandleFunc(a.prefix+"/api/probe-certificate", a.handleProbeCertificate)
	mux.HandleFunc(a.prefix+"/api/test-proxmox", a.handleTestProxmox)
	mux.HandleFunc(a.prefix+"/api/proxmox-resources", a.handleProxmoxResources)
	mux.HandleFunc(a.prefix+"/api/admin-login", a.handleAdminLogin)
	mux.HandleFunc(a.prefix+"/api/admin-resources", a.handleAdminResources)
	mux.HandleFunc(a.prefix+"/api/prepare-proxmox", a.handlePrepareProxmox)
	mux.HandleFunc(a.prefix+"/api/retry-cleanup", a.handleRetryCleanup)
	mux.HandleFunc(a.prefix+"/api/generate-ssh-key", a.handleGenerateSSHKey)
	mux.HandleFunc(a.prefix+"/api/install", a.handleInstall)
	mux.HandleFunc(a.prefix+"/api/cancel", a.handleCancel)
	mux.HandleFunc(a.prefix+"/api/recovery-note", a.handleRecoveryNote)
	mux.HandleFunc(a.prefix+"/api/quit", a.handleQuit)
	return a.securityMiddleware(mux), nil
}

func (a *App) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" && host != "::1" {
			http.Error(w, "loopback access only", 403)
			return
		}
		if !strings.HasPrefix(r.URL.Path, a.prefix+"/") {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("X-Aruba-Session") != a.sessionToken {
				http.Error(w, "invalid installer session", 403)
				return
			}
			if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
				http.Error(w, "application/json required", 415)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store, max-age=0")
		h.Set("Pragma", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (a *App) run(ctx context.Context) error {
	handler, err := a.routes()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	a.listener = listener
	a.server = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 0, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}
	url := fmt.Sprintf("http://127.0.0.1:%d%s/", listener.Addr().(*net.TCPAddr).Port, a.prefix)
	if os.Getenv("ARUBA_INSTALLER_NO_BROWSER") == "1" {
		fmt.Printf("INSTALLER_URL=%s\n", url)
	} else if err := openBrowser(url); err != nil {
		log.Printf("open browser: %v", err)
		fmt.Printf("Open this address: %s\n", url)
	}
	errCh := make(chan error, 1)
	go func() {
		if err := a.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return a.server.Shutdown(sctx)
}

func (a *App) shutdownSoon() {
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return
	}
	a.shuttingDown = true
	a.mu.Unlock()
	go func() {
		time.Sleep(300 * time.Millisecond)
		if a.server != nil {
			ctx, c := context.WithTimeout(context.Background(), 3*time.Second)
			defer c()
			_ = a.server.Shutdown(ctx)
		}
	}()
}

func main() {
	if runtime.GOOS != "windows" && os.Getenv("ARUBA_INSTALLER_ALLOW_NONWINDOWS") != "1" {
		fmt.Fprintln(os.Stderr, "This installer is intended for Windows. Set ARUBA_INSTALLER_ALLOW_NONWINDOWS=1 only for testing.")
		os.Exit(2)
	}
	app, err := newApp()
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.run(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func init() { _ = json.Valid }
