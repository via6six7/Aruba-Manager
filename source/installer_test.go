package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func validRequest(t *testing.T) InstallRequest {
	t.Helper()
	dir := t.TempDir()
	pub := filepath.Join(dir, "id.pub")
	if err := os.WriteFile(pub, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBogusButSyntacticallySingleLine aruba-manager\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return InstallRequest{PreparationID: "prepared", Node: "pve01", Pool: "ArubaManager", StagingStorage: "aruba-stage", VMStorage: "local-lvm", Bridge: "vmbr0", VMName: "aruba-manager", VMIPCIDR: "10.20.30.40/24", Gateway: "10.20.30.1", DNSServers: []string{"10.20.30.10"}, SearchDomain: "example.net", AppHostname: "aruba-manager.example.net", HTTPSPort: 8443, APAllowedCIDRs: []string{"10.50.20.0/24"}, AdminAccessCIDR: "10.20.30.0/24", AdminUsername: "admin", LinuxAdminUser: "arubaadmin", SSHPublicKeyPath: pub, Timezone: "America/Los_Angeles", Cores: 4, MemoryMB: 8192, DiskGB: 64}
}

func testBootstrapConfig() bootstrapConfig {
	return bootstrapConfig{SchemaVersion: 1, Release: appRelease, InstanceID: "0123456789abcdef0123456789abcdef", AppHostname: "aruba-manager.example.net", AppIP: "10.20.30.40", HTTPSPort: 8443, APAllowedCIDRs: []string{"10.50.20.0/24"}, AdminAccessCIDR: "10.20.30.0/24", AdminUsername: "admin", BootstrapPassword: "Test-Bootstrap-Password!2026", Timezone: "America/Los_Angeles", GeneratedAt: "2026-11-09T00:00:00Z", StatusPort: 28765, StatusToken: "0123456789abcdef0123456789abcdef0123456789abcdef"}
}

func TestInstallValidation(t *testing.T) {
	req := validRequest(t)
	ip, err := validateInstallRequest(&req)
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "10.20.30.40" {
		t.Fatalf("unexpected IP %s", ip)
	}
	req.AdminAccessCIDR = "10.99.0.0/16"
	if _, err := validateInstallRequest(&req); err != nil {
		t.Fatalf("a private administrator source network does not need to contain the VM address: %v", err)
	}
	req.APAllowedCIDRs = []string{"8.8.8.0/24"}
	if _, err := validateInstallRequest(&req); err == nil {
		t.Fatal("public AP CIDR should be rejected")
	}
}

func TestCreateNoCloudISO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bootstrap.iso")
	entries := []isoEntry{
		{Name: "user-data", Alias: "USERDATA", Data: []byte("#cloud-config\n")},
		{Name: "meta-data", Alias: "METADATA", Data: []byte("instance-id: test\n")},
		{Name: "network-config", Alias: "NETCFG", Data: []byte("version: 2\n")},
		{Name: "APP.CFG", Alias: "APP.CFG", Data: []byte("{}\n")},
		{Name: "APP.TGZ", Alias: "APP.TGZ", Data: []byte("archive")},
	}
	if err := createRockRidgeISO(path, "CIDATA", entries); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)%isoSector != 0 {
		t.Fatal("ISO is not sector aligned")
	}
	if string(raw[16*isoSector+1:16*isoSector+6]) != "CD001" {
		t.Fatal("missing ISO9660 primary descriptor")
	}
	volume := strings.TrimSpace(string(raw[16*isoSector+40 : 16*isoSector+72]))
	if volume != "CIDATA" {
		t.Fatalf("unexpected volume label %q", volume)
	}
	for _, marker := range []string{"USERDATA;1", "METADATA;1", "NETCFG;1", "APP.CFG;1", "APP.TGZ;1", "RRIP_1991A", "user-data", "meta-data", "network-config"} {
		if !bytes.Contains(raw, []byte(marker)) {
			t.Fatalf("missing ISO marker %q", marker)
		}
	}
}

func TestApplicationSourceArchive(t *testing.T) {
	root := filepath.Join("..", "app-source")
	raw, err := buildAppSourceArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 1024 {
		t.Fatal("application archive is unexpectedly small")
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	foundVersion, foundManifest := false, false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		switch name {
		case "VERSION":
			b, _ := io.ReadAll(tr)
			foundVersion = strings.TrimSpace(string(b)) == appRelease
		case "SOURCE-MANIFEST.sha256":
			foundManifest = true
		}
	}
	if !foundVersion || !foundManifest {
		t.Fatalf("archive incomplete: version=%v manifest=%v", foundVersion, foundManifest)
	}
}

func TestNoCloudNetworkConfigUsesMACAndStaticAddress(t *testing.T) {
	req := validRequest(t)
	raw, err := cloudInitNetworkConfig(req, "02:00:00:12:34:56")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, expected := range []string{"02:00:00:12:34:56", req.VMIPCIDR, req.Gateway, req.DNSServers[0], req.SearchDomain} {
		if !strings.Contains(text, expected) {
			t.Fatalf("network config missing %q", expected)
		}
	}
}

func TestCloudInitDoesNotContainToken(t *testing.T) {
	req := validRequest(t)
	forbidden := "never-put-this-in-cloud-init"
	raw := cloudInitUserData(req, "ssh-ed25519 AAAA test", "Console-Only-Test-Password!2026", testBootstrapConfig())
	if strings.Contains(string(raw), forbidden) {
		t.Fatal("unexpected deployment secret leaked into cloud-init")
	}
	if !strings.Contains(string(raw), "aruba-manager-bootstrap") {
		t.Fatal("bootstrap script missing")
	}
}

func TestPinnedUbuntuMetadata(t *testing.T) {
	if !strings.Contains(ubuntuImageURL, "/release-20261017/") {
		t.Fatal("Ubuntu image URL is not dated")
	}
	if len(ubuntuImageSHA256) != 64 {
		t.Fatal("Ubuntu SHA-256 is invalid")
	}
}

func TestWrongTLSPinStopsBeforeAuthorization(t *testing.T) {
	var authorized atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authorized.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"version":"9.0"}}`))
	}))
	srv.StartTLS()
	defer srv.Close()
	hostport := strings.TrimPrefix(srv.URL, "https://")
	host, portText, _ := strings.Cut(hostport, ":")
	port := 0
	for _, c := range portText {
		port = port*10 + int(c-'0')
	}
	client, err := newProxmoxClient(ProxmoxAuth{Host: host, Port: port, CertificateSHA256: strings.Repeat("0", 64), TokenID: "x@pve!y", TokenSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var out any
	if err := client.get(ctx, "version", &out); err == nil {
		t.Fatal("wrong pin should fail")
	}
	if authorized.Load() {
		t.Fatal("authorization was sent despite TLS pin failure")
	}
}

func TestCorrectTLSPinWorks(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "PVEAPIToken=") {
			t.Error("missing auth")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"version":"9.0"}}`))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	cert := srv.Certificate()
	sum := sha256.Sum256(cert.Raw)
	hostport := strings.TrimPrefix(srv.URL, "https://")
	host, portText, _ := strings.Cut(hostport, ":")
	port := 0
	for _, c := range portText {
		port = port*10 + int(c-'0')
	}
	client, err := newProxmoxClient(ProxmoxAuth{Host: host, Port: port, CertificateSHA256: hex.EncodeToString(sum[:]), TokenID: "x@pve!y", TokenSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var out struct {
		Version string `json:"version"`
	}
	if err := client.get(ctx, "version", &out); err != nil {
		t.Fatal(err)
	}
	if out.Version != "9.0" {
		t.Fatalf("unexpected version %s", out.Version)
	}
}

func TestAdminTicketLoginWithTOTP(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api2/json/access/ticket" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Fatal("administrator password flow must not use an Authorization header")
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			if r.Form.Get("username") != "root@pam" || r.Form.Get("password") != "topsecret" {
				t.Fatalf("unexpected first authentication form: %#v", r.Form)
			}
			_, _ = w.Write([]byte(`{"data":{"ticket":"PVE:root@pam:!tfa!challenge","NeedTFA":1}}`))
			return
		}
		if r.Form.Get("tfa-challenge") != "PVE:root@pam:!tfa!challenge" || r.Form.Get("password") != "totp:123456" {
			t.Fatalf("unexpected second authentication form: %#v", r.Form)
		}
		_, _ = w.Write([]byte(`{"data":{"ticket":"PVE:root@pam:final-ticket","CSRFPreventionToken":"csrf","username":"root@pam"}}`))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	cert := srv.Certificate()
	sum := sha256.Sum256(cert.Raw)
	hostport := strings.TrimPrefix(srv.URL, "https://")
	host, portText, _ := strings.Cut(hostport, ":")
	port := 0
	for _, c := range portText {
		port = port*10 + int(c-'0')
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := loginTicket(ctx, AdminLoginRequest{Host: host, Port: port, CertificateSHA256: hex.EncodeToString(sum[:]), Username: "root@pam", Password: "topsecret", OTPType: "totp", OTP: "123456"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	if client.ticket != "PVE:root@pam:final-ticket" || client.csrf != "csrf" {
		t.Fatal("final ticket was not retained")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected two authentication requests, got %d", calls.Load())
	}
}

func TestPrivilegeNormalization(t *testing.T) {
	a := normalizePrivilegeSet("VM.Audit VM.Allocate,VM.PowerMgmt")
	b := normalizePrivilegeSet("VM.PowerMgmt VM.Audit VM.Allocate")
	if a != b {
		t.Fatalf("privilege sets differ: %q != %q", a, b)
	}
}

func TestCleanupPreparedClosesEphemeralAdministratorSession(t *testing.T) {
	client := &ticketClient{ticket: "ticket", csrf: "csrf", client: &http.Client{}}
	prep := &preparedEnvironment{AdminClient: client}
	app := &App{}
	if err := app.cleanupPrepared(context.Background(), prep); err != nil {
		t.Fatal(err)
	}
	if !prep.CleanupComplete {
		t.Fatal("cleanup did not mark completion")
	}
	if client.ticket != "" || client.csrf != "" {
		t.Fatal("administrator ticket material was not erased")
	}
	if err := app.cleanupPrepared(context.Background(), prep); err != nil {
		t.Fatalf("cleanup should be idempotent: %v", err)
	}
}

func TestUploadUsesContentLengthInsteadOfChunkedEncoding(t *testing.T) {
	payload := bytes.Repeat([]byte("ArubaUploadTest"), 131072)
	path := filepath.Join(t.TempDir(), "payload.qcow2")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	var received int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength <= 0 {
			t.Errorf("missing positive Content-Length: %d", r.ContentLength)
			http.Error(w, "chunked transfer encoding not supported", http.StatusNotImplemented)
			return
		}
		if len(r.TransferEncoding) != 0 {
			t.Errorf("unexpected transfer encoding: %#v", r.TransferEncoding)
			http.Error(w, "chunked transfer encoding not supported", http.StatusNotImplemented)
			return
		}
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			http.Error(w, "bad multipart", http.StatusBadRequest)
			return
		}
		if got := r.FormValue("content"); got != "import" {
			t.Errorf("unexpected content value %q", got)
		}
		file, header, err := r.FormFile("filename")
		if err != nil {
			t.Errorf("missing uploaded file: %v", err)
			http.Error(w, "missing file", http.StatusBadRequest)
			return
		}
		defer file.Close()
		if header.Filename != filepath.Base(path) {
			t.Errorf("unexpected filename %q", header.Filename)
		}
		raw, err := io.ReadAll(file)
		if err != nil {
			t.Errorf("read upload: %v", err)
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		received = int64(len(raw))
		if !bytes.Equal(raw, payload) {
			t.Error("uploaded bytes differ from source file")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":"UPID:pve01:test"}`))
	}))
	defer srv.Close()

	client := &proxmoxClient{base: srv.URL, tokenID: "installer@pve!deploy", tokenSecret: "secret", client: srv.Client()}
	var progressSent, progressTotal int64
	upid, err := client.uploadFile(context.Background(), "pve01", "aruba-stage", "import", path, func(sent, total int64) {
		progressSent, progressTotal = sent, total
	})
	if err != nil {
		t.Fatal(err)
	}
	if upid != "UPID:pve01:test" {
		t.Fatalf("unexpected UPID %q", upid)
	}
	if received != int64(len(payload)) {
		t.Fatalf("server received %d bytes, expected %d", received, len(payload))
	}
	if progressSent != int64(len(payload)) || progressTotal != int64(len(payload)) {
		t.Fatalf("unexpected progress %d/%d", progressSent, progressTotal)
	}
}

func TestUploadRejectsSnippetContentBeforeNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user-data.yaml")
	if err := os.WriteFile(path, []byte("#cloud-config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &proxmoxClient{base: "https://127.0.0.1:1", tokenID: "x", tokenSecret: "y", client: &http.Client{Timeout: 100 * time.Millisecond}}
	_, err := client.uploadFile(context.Background(), "pve01", "aruba-stage", "snippets", path, nil)
	if err == nil || !strings.Contains(err.Error(), "accepts iso, vztmpl, or import") {
		t.Fatalf("expected local content-type rejection, got %v", err)
	}
}

func TestStagingStorageDoesNotRequireSnippets(t *testing.T) {
	storages := []ProxmoxStorage{
		{Storage: "aruba-stage", Type: "dir", Active: 1, Enabled: 1, Content: "import,iso"},
		{Storage: "local-lvm", Type: "lvmthin", Active: 1, Enabled: 1, Content: "images,rootdir"},
	}
	if err := validateStorages(storages, "aruba-stage", "local-lvm"); err != nil {
		t.Fatalf("import+iso staging storage should be accepted: %v", err)
	}
}

func TestVMCreateUsesNoCloudISOWithoutSnippetUpload(t *testing.T) {
	req := validRequest(t)
	values := buildVMCreateValues(req, 120, "aruba-stage:import/base.qcow2", "aruba-stage:iso/bootstrap.iso", "02:00:00:12:34:56")
	if values.Get("ide2") != "aruba-stage:iso/bootstrap.iso,media=cdrom" {
		t.Fatalf("unexpected bootstrap ISO attachment: %q", values.Get("ide2"))
	}
	for _, forbidden := range []string{"cicustom", "ipconfig0", "nameserver", "searchdomain"} {
		if values.Get(forbidden) != "" {
			t.Fatalf("unexpected Proxmox cloud-init field %s=%q", forbidden, values.Get(forbidden))
		}
	}
	if strings.Contains(values.Encode(), "snippets") {
		t.Fatal("VM create payload still references snippets")
	}
	if strings.Contains(values.Get("net0"), "firewall=1") {
		t.Fatal("VM create must not silently enable an unconfigured Proxmox firewall policy")
	}
}

func TestBuildBootstrapISOContainsNoCloudAndApplication(t *testing.T) {
	req := validRequest(t)
	forbiddenSecret := "PROXMOX_TOKEN_MUST_NEVER_ENTER_ISO_7f39c6"
	publicKey, err := readPublicKey(req.SSHPublicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := bootstrapConfig{
		SchemaVersion:     1,
		Release:           appRelease,
		InstanceID:        "0123456789abcdef0123456789abcdef",
		AppHostname:       req.AppHostname,
		AppIP:             "10.20.30.40",
		HTTPSPort:         req.HTTPSPort,
		APAllowedCIDRs:    req.APAllowedCIDRs,
		AdminAccessCIDR:   req.AdminAccessCIDR,
		AdminUsername:     req.AdminUsername,
		BootstrapPassword: "Temporary-Test-Password!123",
		Timezone:          req.Timezone,
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	path := filepath.Join(t.TempDir(), "bootstrap.iso")
	if err := buildBootstrapISO(path, filepath.Join("..", "app-source"), cfg, req, publicKey, "Console-Only-Test-Password!2026", "02:00:00:12:34:56"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"CIDATA", "user-data", "meta-data", "network-config", "APP.CFG", "APP.TGZ", req.AppHostname, req.VMIPCIDR, appRelease} {
		if !bytes.Contains(raw, []byte(expected)) {
			t.Fatalf("bootstrap ISO missing %q", expected)
		}
	}
	if bytes.Contains(raw, []byte(forbiddenSecret)) {
		t.Fatal("unexpected Proxmox secret leaked into bootstrap ISO")
	}
}

func TestPreparationAvoidsSysModifyRoleAndACLAPIs(t *testing.T) {
	var forbiddenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/access/roles") || strings.Contains(r.URL.Path, "/access/acl") || strings.Contains(r.URL.Path, "/token/") {
			forbiddenCalls.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Permission check failed (/, Sys.Modify)"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"9.0","release":"9.0"}}`))
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve01","status":"online"}]}`))
		case "/api2/json/nodes/pve01/storage":
			_, _ = w.Write([]byte(`{"data":[{"storage":"local-lvm","type":"lvmthin","active":1,"enabled":1,"content":"images,rootdir"},{"storage":"aruba-stage","type":"dir","active":1,"enabled":1,"content":"import,iso"}]}`))
		case "/api2/json/nodes/pve01/network":
			_, _ = w.Write([]byte(`{"data":[{"iface":"vmbr0","type":"bridge","active":1}]}`))
		case "/api2/json/pools":
			_, _ = w.Write([]byte(`{"data":[{"poolid":"ArubaManager","comment":"existing"}]}`))
		case "/api2/json/cluster/nextid":
			_, _ = w.Write([]byte(`{"data":"120"}`))
		case "/api2/json/storage":
			// The existing path intentionally differs from the requested default;
			// reusing a compatible operator-selected datastore must still work.
			_, _ = w.Write([]byte(`{"data":[{"storage":"aruba-stage","type":"dir","path":"/mnt/pve/aruba-stage","content":"iso,import","nodes":"pve01","shared":0}]}`))
		default:
			t.Fatalf("unexpected Proxmox request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	client := &ticketClient{base: srv.URL + "/api2/json", host: "pve.example.net", port: 8006, pin: strings.Repeat("a", 64), username: "installer@pve", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	app := &App{adminSession: &adminSession{ID: "session", Username: "installer@pve", Client: client, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}}
	body, err := json.Marshal(PrepareProxmoxRequest{SessionID: "session", Node: "pve01", Pool: "ArubaManager", StagingStorage: "aruba-stage", StagingPath: "", VMStorage: "local-lvm", Bridge: "vmbr0"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/prepare", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	app.handlePrepareProxmox(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("preparation failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if forbiddenCalls.Load() != 0 {
		t.Fatalf("installer called cluster-wide Sys.Modify endpoints %d times", forbiddenCalls.Load())
	}
	var response PrepareProxmoxResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.AuthorizationMode != "ephemeral_admin_session" {
		t.Fatalf("unexpected authorization mode %q", response.AuthorizationMode)
	}
	if response.CreatedPool || response.CreatedStorage {
		t.Fatal("existing pool and storage should have been reused")
	}
}

func TestVMCreateDoesNotUseRegisteredTags(t *testing.T) {
	req := validRequest(t)
	values := buildVMCreateValues(req, 120, "aruba-stage:import/base.qcow2", "aruba-stage:iso/bootstrap.iso", "02:00:00:12:34:56")
	if got := values.Get("tags"); got != "" {
		t.Fatalf("VM create unexpectedly sets tags %q; registered tag policies can require Sys.Modify on /", got)
	}
}

func TestVMCreateOmitsBlankPool(t *testing.T) {
	req := validRequest(t)
	req.Pool = ""
	values := buildVMCreateValues(req, 120, "aruba-stage:import/base.qcow2", "aruba-stage:iso/bootstrap.iso", "02:00:00:12:34:56")
	if _, exists := values["pool"]; exists {
		t.Fatal("blank optional pool must be omitted from the Proxmox request")
	}
}

func TestGuestBootstrapRetriesTransientOnlineOperations(t *testing.T) {
	script := guestBootstrapScript("0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef0123456789abcdef", 28765, "10.20.30.40")
	for _, expected := range []string{
		`retry 3 15 run_with_heartbeat "Ubuntu package metadata update" 12m apt-get`,
		`retry 4 15 curl`,
		`retry 3 15 run_with_heartbeat "Container digest resolution" 8m ./scripts/lock-images.sh`,
		`retry 2 30 run_with_heartbeat "Container build" 60m docker compose --progress plain build`,
		`run_with_heartbeat "Application migration and service startup" 15m \
  /usr/local/sbin/aruba-manager-up`,
		// the start-up script is what runs compose (and the optional RADIUS container, only if its image exists)
		"docker compose up -d --remove-orphans --no-build\nif docker image inspect aruba-manager-radius:0.1.4.5",
	} {
		if !strings.Contains(script, expected) {
			t.Fatalf("guest bootstrap is missing retry protection for %q", expected)
		}
	}
}

func TestTicketUploadUsesContentLengthAndCSRF(t *testing.T) {
	payload := bytes.Repeat([]byte("DirectTicketUpload"), 32768)
	path := filepath.Join(t.TempDir(), "bootstrap.iso")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	var called atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Store(true)
		if r.Header.Get("Cookie") != "PVEAuthCookie=ticket-value" {
			t.Errorf("missing administrator ticket cookie")
		}
		if r.Header.Get("CSRFPreventionToken") != "csrf-value" {
			t.Errorf("missing CSRF token")
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("direct-session upload unexpectedly used an API token")
		}
		if r.ContentLength <= 0 || len(r.TransferEncoding) != 0 {
			t.Errorf("upload was not fixed-length: length=%d transfer=%v", r.ContentLength, r.TransferEncoding)
		}
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			t.Fatal(err)
		}
		if r.FormValue("content") != "iso" {
			t.Fatalf("unexpected upload content %q", r.FormValue("content"))
		}
		file, _, err := r.FormFile("filename")
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		received, _ := io.ReadAll(file)
		if !bytes.Equal(received, payload) {
			t.Fatal("uploaded bytes differ")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":"UPID:pve01:upload"}`))
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL, ticket: "ticket-value", csrf: "csrf-value", client: srv.Client()}
	upid, err := client.uploadFile(context.Background(), "pve01", "aruba-stage", "iso", path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !called.Load() || upid != "UPID:pve01:upload" {
		t.Fatalf("unexpected result called=%v upid=%q", called.Load(), upid)
	}
}

func TestPinnedClientHasNoGlobalUploadTimeout(t *testing.T) {
	client, _, err := pinnedHTTPClient("127.0.0.1", 8006, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if client.Timeout != 0 {
		t.Fatalf("global HTTP timeout %s can terminate a valid multi-gigabyte upload", client.Timeout)
	}
}

func TestVerifyVMIDAvailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api2/json/cluster/nextid" || r.URL.Query().Get("vmid") != "321" {
			t.Fatalf("unexpected VM ID probe %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":"321"}`))
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	if err := verifyVMIDAvailable(context.Background(), client, 321); err != nil {
		t.Fatal(err)
	}
}

func TestStorageCapabilityAndCapacityValidation(t *testing.T) {
	storages := []ProxmoxStorage{
		{Storage: "aruba-stage", Type: "dir", Active: 1, Enabled: 1, Content: "iso,import", Avail: 12 << 30},
		{Storage: "local-lvm", Type: "lvmthin", Active: 1, Enabled: 1, Content: "images,rootdir", Avail: 100 << 30},
	}
	if err := validateStorages(storages, "aruba-stage", "local-lvm"); err != nil {
		t.Fatal(err)
	}
	if err := validateStorageCapacity(storages, "aruba-stage", "local-lvm", 4<<30, 64); err != nil {
		t.Fatal(err)
	}
	storages[0].Avail = 4 << 30
	if err := validateStorageCapacity(storages, "aruba-stage", "local-lvm", 4<<30, 64); err == nil {
		t.Fatal("insufficient staging capacity should fail")
	}
	storages[0].Avail = 12 << 30
	storages[1].Content = "rootdir"
	if err := validateStorages(storages, "aruba-stage", "local-lvm"); err == nil {
		t.Fatal("VM storage without images content should fail")
	}
}

func TestFinalizeVMDetachesISOAndProtectsVM(t *testing.T) {
	var updateCalls atomic.Int32
	var configReads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "PVEAuthCookie=ticket" {
			t.Fatal("missing ticket cookie")
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/config":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			n := updateCalls.Add(1)
			if n == 1 {
				if r.Form.Get("delete") != "ide2" || r.Form.Get("protection") != "" {
					t.Fatalf("unexpected detach form %#v", r.Form)
				}
			} else if n == 2 {
				if r.Form.Get("protection") != "1" || r.Form.Get("delete") != "" {
					t.Fatalf("unexpected protection form %#v", r.Form)
				}
			} else {
				t.Fatalf("unexpected extra finalization update %d", n)
			}
			_, _ = w.Write([]byte(`{"data":null}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/config":
			n := configReads.Add(1)
			if n == 1 {
				_, _ = w.Write([]byte(`{"data":{"protection":0}}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"protection":1}}`))
			}
		default:
			t.Fatalf("unexpected finalization request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	if err := finalizeVM(context.Background(), client, "pve01", 120); err != nil {
		t.Fatal(err)
	}
	if updateCalls.Load() != 2 || configReads.Load() != 2 {
		t.Fatalf("unexpected finalization calls update=%d read=%d", updateCalls.Load(), configReads.Load())
	}
}

func TestCleanupFailedVMStopsAndPurges(t *testing.T) {
	var stopCalls atomic.Int32
	var deleteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/config":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("delete") != "ide2" || r.Form.Get("protection") != "0" {
				t.Fatalf("unexpected failed-VM unprotect form %#v", r.Form)
			}
			_, _ = w.Write([]byte(`{"data":null}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/status/stop":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("skiplock") != "" {
				t.Fatal("non-root cleanup must not request skiplock")
			}
			stopCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":null}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api2/json/nodes/pve01/qemu/120":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) != 0 || r.ContentLength > 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != "" {
				t.Fatalf("Proxmox DELETE must not contain a request body: length=%d content-length=%d transfer=%v content-type=%q", len(raw), r.ContentLength, r.TransferEncoding, r.Header.Get("Content-Type"))
			}
			values := r.URL.Query()
			if values.Get("purge") != "1" || values.Get("destroy-unreferenced-disks") != "1" {
				t.Fatalf("unexpected VM delete query %#v", values)
			}
			deleteCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":null}`))
		default:
			t.Fatalf("unexpected cleanup request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	if err := cleanupFailedVM(client, "pve01", 120); err != nil {
		t.Fatal(err)
	}
	if stopCalls.Load() != 1 || deleteCalls.Load() != 1 {
		t.Fatalf("unexpected cleanup calls stop=%d delete=%d", stopCalls.Load(), deleteCalls.Load())
	}
}

func TestPreparationCreatesModernDirectoryStagingStorageWithoutRoles(t *testing.T) {
	var storageCreates atomic.Int32
	var poolCreates atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/access/") {
			t.Fatalf("preparation must not call access-control endpoint %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"9.0"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve01","status":"online"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve01/storage":
			_, _ = w.Write([]byte(`{"data":[{"storage":"local-lvm","type":"lvmthin","active":1,"enabled":1,"content":"images,rootdir"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve01/network":
			_, _ = w.Write([]byte(`{"data":[{"iface":"vmbr0","type":"bridge","active":1}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/pools":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/cluster/nextid":
			_, _ = w.Write([]byte(`{"data":"120"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/storage":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/pools":
			poolCreates.Add(1)
			t.Fatal("blank optional pool should not be created")
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/storage":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			values, err := url.ParseQuery(string(raw))
			if err != nil {
				t.Fatal(err)
			}
			for key, expected := range map[string]string{
				"storage": "aruba-stage", "type": "dir", "path": "/var/lib/vz/aruba-stage",
				"content": "import,iso", "nodes": "pve01", "create-base-path": "1", "create-subdirs": "1",
			} {
				if values.Get(key) != expected {
					t.Fatalf("storage parameter %s=%q, expected %q", key, values.Get(key), expected)
				}
			}
			if values.Get("mkdir") != "" {
				t.Fatal("deprecated mkdir storage parameter must not be used")
			}
			storageCreates.Add(1)
			_, _ = w.Write([]byte(`{"data":null}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", username: "operator@pve", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	app := &App{adminSession: &adminSession{ID: "session", Username: "operator@pve", Client: client, ExpiresAt: time.Now().Add(time.Hour)}}
	body, _ := json.Marshal(PrepareProxmoxRequest{SessionID: "session", Node: "pve01", Pool: "", StagingStorage: "aruba-stage", StagingPath: "/var/lib/vz/aruba-stage", VMStorage: "local-lvm", Bridge: "vmbr0"})
	rec := httptest.NewRecorder()
	app.handlePrepareProxmox(rec, httptest.NewRequest(http.MethodPost, "/prepare", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("preparation failed: %d %s", rec.Code, rec.Body.String())
	}
	if storageCreates.Load() != 1 || poolCreates.Load() != 0 {
		t.Fatalf("unexpected create counts storage=%d pool=%d", storageCreates.Load(), poolCreates.Load())
	}
}

func TestCompleteDeploymentStateMachineAgainstMockProxmox(t *testing.T) {
	var uploads atomic.Int32
	var createCalls atomic.Int32
	var resizeCalls atomic.Int32
	var startCalls atomic.Int32
	var finalizeCalls atomic.Int32
	var uploadedDeletes atomic.Int32
	var forbiddenAccessCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/access/roles") || strings.Contains(r.URL.Path, "/access/acl") || strings.Contains(r.URL.Path, "/token/") {
			forbiddenAccessCalls.Add(1)
			http.Error(w, "Sys.Modify forbidden", http.StatusForbidden)
			return
		}
		if r.Header.Get("Cookie") != "PVEAuthCookie=ticket" {
			t.Errorf("missing administrator ticket for %s %s", r.Method, r.URL.Path)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("CSRFPreventionToken") != "csrf" {
			t.Errorf("missing CSRF token for %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"9.0"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve01/storage":
			_, _ = w.Write([]byte(`{"data":[{"storage":"aruba-stage","type":"dir","active":1,"enabled":1,"content":"import,iso","avail":21474836480},{"storage":"local-lvm","type":"lvmthin","active":1,"enabled":1,"content":"images,rootdir","avail":107374182400}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/cluster/nextid" && r.URL.Query().Get("vmid") == "120":
			_, _ = w.Write([]byte(`{"data":"120"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve01/storage/aruba-stage/upload":
			if r.ContentLength <= 0 || len(r.TransferEncoding) != 0 {
				t.Fatalf("mock deployment upload was not fixed-length")
			}
			if err := r.ParseMultipartForm(8 << 20); err != nil {
				t.Fatal(err)
			}
			content := r.FormValue("content")
			if content != "import" && content != "iso" {
				t.Fatalf("unexpected upload content %q", content)
			}
			n := uploads.Add(1)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"data":"UPID:pve01:upload:%d"}`, n)))
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/tasks/") && strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve01/qemu":
			raw, _ := io.ReadAll(r.Body)
			values, _ := url.ParseQuery(string(raw))
			for _, key := range []string{"vmid", "scsi0", "ide2", "net0"} {
				if values.Get(key) == "" {
					t.Fatalf("VM create missing %s", key)
				}
			}
			if values.Get("tags") != "" || values.Get("cicustom") != "" {
				t.Fatalf("VM create contains prohibited fields: %#v", values)
			}
			if strings.Contains(values.Get("net0"), "firewall=1") {
				t.Fatal("VM create unexpectedly enabled the Proxmox firewall without rules")
			}
			createCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":"UPID:pve01:create"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/resize":
			resizeCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":"UPID:pve01:resize"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/status/start":
			startCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":"UPID:pve01:start"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/config":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			n := finalizeCalls.Add(1)
			if n == 1 {
				if r.Form.Get("delete") != "ide2" || r.Form.Get("protection") != "" {
					t.Fatalf("unexpected detach form %#v", r.Form)
				}
			} else if n == 2 {
				if uploadedDeletes.Load() != 2 {
					t.Fatalf("VM was protected before staged secret-bearing artifacts were deleted: deletes=%d", uploadedDeletes.Load())
				}
				if r.Form.Get("protection") != "1" || r.Form.Get("delete") != "" {
					t.Fatalf("unexpected protect form %#v", r.Form)
				}
			} else {
				t.Fatalf("unexpected extra finalization call %d", n)
			}
			_, _ = w.Write([]byte(`{"data":null}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/config":
			_, _ = w.Write([]byte(`{"data":{"protection":1}}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve01/storage/aruba-stage/content/"):
			uploadedDeletes.Add(1)
			_, _ = w.Write([]byte(`{"data":null}`))
		default:
			t.Fatalf("unexpected mock Proxmox request %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
	}))
	defer srv.Close()

	temp := t.TempDir()
	image := filepath.Join(temp, "ubuntu.qcow2")
	if err := os.WriteFile(image, append([]byte{'Q', 'F', 'I', 0xfb}, bytes.Repeat([]byte{0}, 1<<20)...), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	app := &App{
		tempDir:      temp,
		appSourceDir: filepath.Join("..", "app-source"),
		downloadImageFn: func(context.Context) (string, error) {
			return image, nil
		},
		waitForApplicationFn: func(_ context.Context, ip string, port int, instance, release string, _ time.Duration, _ func(string)) error {
			if ip != "10.20.30.40" || port != 8443 || instance == "" || release != appRelease {
				return fmt.Errorf("unexpected readiness parameters")
			}
			return nil
		},
	}
	req := validRequest(t)
	req.AdminClient = client
	req.VMID = 120
	result, err := app.runInstall(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || result.Status != "ready" || result.VMID != 120 {
		t.Fatalf("unexpected install result %#v", result)
	}
	if uploads.Load() != 2 || createCalls.Load() != 1 || resizeCalls.Load() != 1 || startCalls.Load() != 1 || finalizeCalls.Load() != 2 || uploadedDeletes.Load() != 2 {
		t.Fatalf("unexpected call counts uploads=%d create=%d resize=%d start=%d finalize=%d deletes=%d", uploads.Load(), createCalls.Load(), resizeCalls.Load(), startCalls.Load(), finalizeCalls.Load(), uploadedDeletes.Load())
	}
	if forbiddenAccessCalls.Load() != 0 {
		t.Fatalf("complete deployment touched access-control endpoints %d times", forbiddenAccessCalls.Load())
	}
}

func TestInstallerUIElementContract(t *testing.T) {
	htmlRaw, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlRaw)
	js := string(jsRaw)

	idPattern := regexp.MustCompile(`\bid="([^"]+)"`)
	htmlIDs := make(map[string]int)
	for _, match := range idPattern.FindAllStringSubmatch(html, -1) {
		htmlIDs[match[1]]++
	}
	var duplicateIDs []string
	for id, count := range htmlIDs {
		if count != 1 {
			duplicateIDs = append(duplicateIDs, fmt.Sprintf("%s (%d)", id, count))
		}
	}
	sort.Strings(duplicateIDs)
	if len(duplicateIDs) > 0 {
		t.Fatalf("HTML IDs must be unique: %s", strings.Join(duplicateIDs, ", "))
	}

	uiBlockPattern := regexp.MustCompile(`(?s)const UI_IDS=\[(.*?)\];`)
	uiBlock := uiBlockPattern.FindStringSubmatch(js)
	if len(uiBlock) != 2 {
		t.Fatal("app.js does not declare the UI_IDS runtime contract")
	}
	quotedPattern := regexp.MustCompile(`['"]([A-Za-z][A-Za-z0-9_-]*)['"]`)
	contractIDs := make(map[string]bool)
	for _, match := range quotedPattern.FindAllStringSubmatch(uiBlock[1], -1) {
		contractIDs[match[1]] = true
	}

	refPattern := regexp.MustCompile(`\$\(['"]([A-Za-z][A-Za-z0-9_-]*)['"]\)`)
	referencedIDs := make(map[string]bool)
	for _, match := range refPattern.FindAllStringSubmatch(js, -1) {
		referencedIDs[match[1]] = true
	}

	var failures []string
	for id := range referencedIDs {
		if htmlIDs[id] != 1 {
			failures = append(failures, fmt.Sprintf("JavaScript references missing HTML element #%s", id))
		}
		if !contractIDs[id] {
			failures = append(failures, fmt.Sprintf("JavaScript element #%s is absent from UI_IDS", id))
		}
	}
	for id := range contractIDs {
		if htmlIDs[id] != 1 {
			failures = append(failures, fmt.Sprintf("UI_IDS requires missing HTML element #%s", id))
		}
	}
	for id := range htmlIDs {
		if !contractIDs[id] {
			failures = append(failures, fmt.Sprintf("HTML element #%s is absent from UI_IDS", id))
		}
	}
	sort.Strings(failures)
	if len(failures) > 0 {
		t.Fatalf("installer UI contract failed:\n%s", strings.Join(failures, "\n"))
	}
	if !contractIDs["planAdmin"] {
		t.Fatal("step-two planAdmin regression guard is missing")
	}
}

func TestInstallerUIPagesAndStepsAreContiguous(t *testing.T) {
	htmlRaw, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlRaw)
	panels := regexp.MustCompile(`data-panel="([0-9]+)"`).FindAllStringSubmatch(html, -1)
	steps := regexp.MustCompile(`data-step="([0-9]+)"`).FindAllStringSubmatch(html, -1)
	if len(panels) != 7 || len(steps) != 7 {
		t.Fatalf("expected 7 panels and 7 steps, found %d panels and %d steps", len(panels), len(steps))
	}
	for i := 0; i < 7; i++ {
		want := fmt.Sprintf("%d", i)
		if panels[i][1] != want {
			t.Fatalf("panel %d has data-panel=%q", i, panels[i][1])
		}
		if steps[i][1] != want {
			t.Fatalf("step %d has data-step=%q", i, steps[i][1])
		}
	}
}

func TestInstallerUIHasFailClosedRuntimeBoundary(t *testing.T) {
	jsRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsRaw)
	for _, required := range []string{
		"assertUIContract()",
		"window.addEventListener('error'",
		"window.addEventListener('unhandledrejection'",
		"renderFatal(event.error||event.message)",
		"Installer UI integrity error",
	} {
		if !strings.Contains(js, required) {
			t.Fatalf("installer UI is missing fail-closed guard %q", required)
		}
	}
}

func TestVMCreateUsesStandardVGAAndRetainsSerialDiagnostics(t *testing.T) {
	req := validRequest(t)
	values := buildVMCreateValues(req, 120, "aruba-stage:import/base.qcow2", "aruba-stage:iso/bootstrap.iso", "02:00:00:12:34:56")
	if got := values.Get("vga"); got != "std" {
		t.Fatalf("VM must use Proxmox Standard VGA, got %q", got)
	}
	if got := values.Get("serial0"); got != "socket" {
		t.Fatalf("VM should retain serial diagnostics without redirecting the display, got %q", got)
	}
	if values.Get("vga") == "serial0" {
		t.Fatal("serial0 display disables VGA and regresses the noVNC boot console")
	}
}

func TestInstallerExplainsCredentialModelBeforeDeployment(t *testing.T) {
	html, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(html)
	for _, required := range []string{
		"There is no shared default password",
		"generated temporary console recovery password",
		"direct root login is disabled",
		"Save deployment credentials now",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("credential explanation missing %q", required)
		}
	}
}

func TestGuestBootstrapScriptPublishesDiagnosticStages(t *testing.T) {
	script := guestBootstrapScript("0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef0123456789abcdef", 28765, "10.20.30.40")
	for _, stage := range []string{"boot", "apt_update", "base_packages", "connectivity", "payload", "docker_repository", "docker_install", "source", "secrets", "images", "preflight", "build", "services", "firewall", "health", "complete", "failed"} {
		if !strings.Contains(script, "status "+stage) {
			t.Fatalf("bootstrap script does not publish stage %q", stage)
		}
	}
	if !strings.Contains(script, "/var/lib/aruba-manager-installer/status.json") {
		t.Fatal("bootstrap status file is missing")
	}
}

func TestReadGuestBootstrapStatusThroughProxmoxAgent(t *testing.T) {
	var execCalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/agent/ping":
			_, _ = w.Write([]byte(`{"data":{}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/agent/exec":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			commands := r.Form["command"]
			if len(commands) != 2 || commands[0] != "/usr/bin/cat" || commands[1] != "/var/lib/aruba-manager-installer/status.json" {
				t.Fatalf("unexpected guest command %#v", commands)
			}
			execCalled.Store(true)
			_, _ = w.Write([]byte(`{"data":{"pid":77}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes/pve01/qemu/120/agent/exec-status":
			if r.URL.Query().Get("pid") != "77" {
				t.Fatalf("unexpected pid %q", r.URL.Query().Get("pid"))
			}
			_, _ = w.Write([]byte(`{"data":{"exited":1,"exitcode":0,"out-data":"{\"stage\":\"build\",\"message\":\"Building application containers\",\"updated\":\"2026-11-10T00:00:00Z\",\"instance_id\":\"0123456789abcdef0123456789abcdef\"}\n"}}`))
		default:
			t.Fatalf("unexpected guest-agent request %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	status, err := readGuestBootstrapStatus(context.Background(), client, "pve01", 120, "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if !execCalled.Load() || status.Stage != "build" || status.Message != "Building application containers" {
		t.Fatalf("unexpected bootstrap status %#v", status)
	}
}

func TestWaitForApplicationDetailedAcceptsInstanceBoundReadiness(t *testing.T) {
	instance := "0123456789abcdef"
	release := appRelease
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"status":"ready","version":%q,"instance_id":%q}`, release, instance)
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!doctype html><title>Aruba Standalone Manager</title>"))
		default:
			t.Errorf("unexpected readiness path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	host, port := hostPortOf(t, srv.URL)
	var messages []string
	err := waitForApplicationDetailed(context.Background(), nil, "", 0, host, port, 0, "", instance, release, 5*time.Second, func(_ string, message string) {
		messages = append(messages, message)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) == 0 || !strings.Contains(messages[len(messages)-1], "readiness") {
		t.Fatalf("readiness progress was not reported: %#v", messages)
	}
}

func hostPortOf(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

// A JSON /readyz alone must not be enough to accept an install: v0.1.4.14 answered
// /readyz correctly while the first request for the GUI froze the API process.
func TestWaitForApplicationDetailedRequiresTheGUIToBeServed(t *testing.T) {
	instance, release := "0123456789abcdef", appRelease
	readyz := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ready","version":%q,"instance_id":%q}`, release, instance)
	}
	cases := []struct {
		name    string
		handler func(wedged *atomic.Bool) http.HandlerFunc
		want    string
	}{
		{"GUI returns HTTP 503", func(*atomic.Bool) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/readyz" {
					readyz(w)
					return
				}
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			}
		}, "GET / returned HTTP 503"},
		{"GUI path returns a different document", func(*atomic.Bool) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/readyz" {
					readyz(w)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><title>Some other service</title></html>"))
			}
		}, "did not return the Aruba Manager GUI page"},
		{"API stops answering once the GUI page was requested", func(wedged *atomic.Bool) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/readyz" {
					if wedged.Load() {
						http.Error(w, "wedged", http.StatusServiceUnavailable)
						return
					}
					readyz(w)
					return
				}
				wedged.Store(true)
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<title>Aruba Standalone Manager</title>"))
			}
		}, "stopped answering after the GUI page was requested"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			previous := readyPollInterval
			readyPollInterval = 20 * time.Millisecond
			t.Cleanup(func() { readyPollInterval = previous })
			var wedged atomic.Bool
			srv := httptest.NewTLSServer(tc.handler(&wedged))
			defer srv.Close()
			host, port := hostPortOf(t, srv.URL)
			var warnings []string
			err := waitForApplicationDetailed(context.Background(), nil, "", 0, host, port, 0, "", instance, release, 400*time.Millisecond, func(level, message string) {
				if level == "warn" {
					warnings = append(warnings, message)
				}
			})
			if err == nil {
				t.Fatal("installation was accepted although the web GUI is not served correctly")
			}
			if !strings.Contains(err.Error(), "web GUI acceptance check did not pass") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error does not explain the GUI failure (want %q): %v", tc.want, err)
			}
			if len(warnings) == 0 || !strings.Contains(warnings[0], tc.want) {
				t.Fatalf("operator was not warned about the GUI failure: %#v", warnings)
			}
		})
	}
}

func TestWaitForApplicationDetailedFailsFastOnGuestBootstrapFailure(t *testing.T) {
	var execCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agent/ping"):
			_, _ = w.Write([]byte(`{"data":{}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/agent/exec"):
			n := execCount.Add(1)
			_, _ = fmt.Fprintf(w, `{"data":{"pid":%d}}`, n)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
			pid := r.URL.Query().Get("pid")
			if pid == "1" {
				_, _ = w.Write([]byte(`{"data":{"exited":1,"exitcode":0,"out-data":"{\"stage\":\"failed\",\"message\":\"Bootstrap command failed\",\"updated\":\"2026-11-10T00:00:00Z\",\"line\":123,\"instance_id\":\"instance\"}\n"}}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"exited":1,"exitcode":0,"out-data":"failure log tail\n"}}`))
			}
		default:
			t.Fatalf("unexpected failure-diagnostic request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	err := waitForApplicationDetailed(context.Background(), client, "pve01", 120, "127.0.0.1", 1, 0, "", "instance", appRelease, 20*time.Second, nil)
	if err == nil || !strings.Contains(err.Error(), "line 123") || !strings.Contains(err.Error(), "failure log tail") {
		t.Fatalf("expected immediate guest bootstrap diagnostic, got %v", err)
	}
}

func TestBootstrapHeartbeatDoesNotDelayCompletedCommandsByThirtySeconds(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	if !strings.Contains(script, "sleep 5") || !strings.Contains(script, "elapsed % 30 == 0") {
		t.Fatal("bootstrap heartbeat must poll command completion frequently while emitting at 30-second intervals")
	}
	if strings.Contains(script, "while kill -0 \"$pid\" 2>/dev/null; do\n    sleep 30") {
		t.Fatal("bootstrap still sleeps 30 seconds before noticing a completed command")
	}
}

func TestBootstrapUsesDocumentedComposeProgressFlagOrder(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	if !strings.Contains(script, "docker compose --progress plain build") {
		t.Fatal("bootstrap must place the global Compose --progress flag before the build subcommand")
	}
	if strings.Contains(script, "docker compose build --pull --progress") || strings.Contains(script, "docker compose --progress plain build --pull") {
		t.Fatal("bootstrap contains the old ambiguous Compose progress flag order")
	}
}

func TestCloudInitIncludesIndependentBootstrapStatusChannel(t *testing.T) {
	req := validRequest(t)
	cfg := testBootstrapConfig()
	raw := string(cloudInitUserData(req, "ssh-ed25519 AAAA test", "Console-Recovery-Only-2026!", cfg))
	for _, required := range []string{
		"/usr/local/lib/aruba-manager/bootstrap_status_server.py",
		"/usr/local/sbin/aruba-manager-bootstrap",
		"status_port",
		"status_token",
		"run_with_heartbeat",
		"console_note",
		cfg.InstanceID,
		cfg.StatusToken,
		fmt.Sprintf("%d", cfg.StatusPort),
	} {
		if !strings.Contains(raw, required) {
			t.Fatalf("cloud-init user-data missing independent bootstrap telemetry marker %q", required)
		}
	}
}

func TestCloudInitProvidesConsoleRecoveryPasswordButDisablesSSHPassword(t *testing.T) {
	req := validRequest(t)
	password := "Console-Recovery-Only-2026!"
	raw := string(cloudInitUserData(req, "ssh-ed25519 AAAA test", password, testBootstrapConfig()))
	for _, required := range []string{"ssh_pwauth: false", "disable_root: true", "lock_passwd: false", "chpasswd:", "expire: false", "type: text", password} {
		if !strings.Contains(raw, required) {
			t.Fatalf("cloud-init user-data missing %q", required)
		}
	}
}

func TestRecoveryNoteAvailableWhileInstallationIsRunning(t *testing.T) {
	app := &App{
		pendingResult: &InstallResult{
			Status:                     "installing",
			VMID:                       777,
			VMName:                     "aruba-manager",
			ApplicationURL:             "https://aruba-manager.example.net:8443/",
			ApplicationUsername:        "admin",
			OneTimeApplicationPassword: "App-Recovery-Test!2026",
			LinuxAdminUser:             "arubaadmin",
			OneTimeLinuxPassword:       "Linux-Console-Test!2026",
			SSHPrivateKeyPath:          `C:\\Temp\\aruba-manager-ed25519`,
			InstanceID:                 "test-instance",
			ProductVersion:             appRelease,
			CompletedAt:                time.Now().UTC().Format(time.RFC3339),
			ProxmoxCleanupStatus:       "pending",
		},
		install: &installProcess{running: true},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/recovery-note", nil)
	resp := httptest.NewRecorder()
	app.handleRecoveryNote(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected recovery note during installation, got HTTP %d: %s", resp.Code, resp.Body.String())
	}
	body := resp.Body.String()
	for _, expected := range []string{
		"Deployment status: installing",
		"One-time application password: App-Recovery-Test!2026",
		"Temporary Linux console recovery password: Linux-Console-Test!2026",
		"installation still running",
		"SSH password authentication and root login are disabled",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("recovery note missing %q: %s", expected, body)
		}
	}
}

func TestCredentialsArePublishedBeforeExternalDownload(t *testing.T) {
	req := validRequest(t)
	req.AdminClient = &ticketClient{}
	app := &App{
		downloadImageFn: func(context.Context) (string, error) {
			return "", fmt.Errorf("simulated offline failure")
		},
		subscribers: make(map[chan Event]struct{}),
	}
	ch := app.addSubscriber()
	defer app.removeSubscriber(ch)
	_, err := app.runInstall(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "simulated offline failure") {
		t.Fatalf("expected simulated download failure, got %v", err)
	}
	found := false
	for {
		select {
		case ev := <-ch:
			if ev.Type == "credentials" {
				found = true
				data, ok := ev.Data.(InstallResult)
				if !ok {
					t.Fatalf("credential event has unexpected payload type %T", ev.Data)
				}
				if data.OneTimeApplicationPassword == "" || data.OneTimeLinuxPassword == "" {
					t.Fatal("credential event omitted recovery passwords")
				}
			}
		default:
			if !found {
				t.Fatal("credentials were not published before the external download failed")
			}
			return
		}
	}
}

func TestConsoleRecoveryPasswordIsStrongAndKeyboardFriendly(t *testing.T) {
	password, err := randomConsolePassword()
	if err != nil {
		t.Fatal(err)
	}
	if len(password) != 27 {
		t.Fatalf("unexpected recovery password length %d", len(password))
	}
	if !regexp.MustCompile(`^[A-HJ-NP-Za-km-np-z2-9]{6}(?:-[A-HJ-NP-Za-km-np-z2-9]{6}){3}$`).MatchString(password) {
		t.Fatalf("console recovery password is not in the approved keyboard-friendly format: %q", password)
	}
}

func TestReadBootstrapStatusHTTPValidatesInstance(t *testing.T) {
	instance := "0123456789abcdef0123456789abcdef"
	token := "0123456789abcdef0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status/"+token {
			t.Fatalf("unexpected status path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"stage":"apt_update","message":"Updating Ubuntu package metadata","updated":"2026-11-10T00:00:00Z","instance_id":%q}`, instance)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	statusPort, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	status, err := readBootstrapStatusHTTP(context.Background(), srv.Client(), host, statusPort, token, instance)
	if err != nil {
		t.Fatal(err)
	}
	if status.Stage != "apt_update" || status.InstanceID != instance {
		t.Fatalf("unexpected status %#v", status)
	}
	if _, err := readBootstrapStatusHTTP(context.Background(), srv.Client(), host, statusPort, token, "different-instance"); err == nil {
		t.Fatal("status from a different deployment instance must be rejected")
	}
}

func TestWaitForApplicationDetailedFailsFromDirectStatusBeforeGuestAgent(t *testing.T) {
	instance := "0123456789abcdef0123456789abcdef"
	token := "fedcba9876543210fedcba9876543210fedcba9876543210"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"stage":"failed","message":"First-boot installation failed","updated":"2026-11-10T00:00:00Z","line":88,"detail":"Docker registry TLS connection failed","instance_id":%q}`, instance)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host, portText, _ := net.SplitHostPort(u.Host)
	statusPort, _ := strconv.Atoi(portText)
	err := waitForApplicationDetailed(context.Background(), nil, "", 0, host, 1, statusPort, token, instance, appRelease, 10*time.Second, nil)
	if err == nil || !strings.Contains(err.Error(), "line 88") || !strings.Contains(err.Error(), "Docker registry TLS connection failed") {
		t.Fatalf("expected direct first-boot failure detail, got %v", err)
	}
}

func TestGuestAgentPingUsesPOST(t *testing.T) {
	var pingMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent/ping"):
			pingMethod = r.Method
			_, _ = w.Write([]byte(`{"data":{}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/exec"):
			_, _ = w.Write([]byte(`{"data":{"pid":1}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
			_, _ = w.Write([]byte(`{"data":{"exited":1,"exitcode":0,"out-data":"ok\n"}}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client := &ticketClient{base: srv.URL + "/api2/json", ticket: "ticket", csrf: "csrf", client: srv.Client()}
	if _, err := guestExec(context.Background(), client, "pve01", 120, "/bin/true"); err != nil {
		t.Fatal(err)
	}
	if pingMethod != http.MethodPost {
		t.Fatalf("Proxmox guest-agent ping must use POST, got %s", pingMethod)
	}
}

func TestDecodeGuestAgentTextSupportsBase64AndPlainText(t *testing.T) {
	plain := `{"stage":"build"}`
	if got := decodeGuestAgentText(plain); got != plain {
		t.Fatalf("plain guest-agent output changed: %q", got)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("failure log tail\n"))
	if got := decodeGuestAgentText(encoded); got != "failure log tail" {
		t.Fatalf("base64 guest-agent output was not decoded: %q", got)
	}
}

func TestDeleteRequestParametersUseQueryWithoutBody(t *testing.T) {
	tests := []struct {
		name   string
		client func(string, *http.Client) pveOperator
	}{
		{
			name: "administrator ticket",
			client: func(base string, httpClient *http.Client) pveOperator {
				return &ticketClient{base: base, ticket: "ticket", csrf: "csrf", client: httpClient}
			},
		},
		{
			name: "API token",
			client: func(base string, httpClient *http.Client) pveOperator {
				return &proxmoxClient{base: base, tokenID: "user@pve!token", tokenSecret: "secret", client: httpClient}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete {
					t.Fatalf("expected DELETE, got %s", r.Method)
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				if len(raw) != 0 || r.ContentLength > 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != "" {
					w.WriteHeader(http.StatusNotImplemented)
					_, _ = w.Write([]byte(`{"message":"Unexpected content for method DELETE"}`))
					return
				}
				if r.URL.Query().Get("purge") != "1" || r.URL.Query().Get("destroy-unreferenced-disks") != "1" {
					t.Fatalf("missing DELETE query parameters: %s", r.URL.RawQuery)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":null}`))
			}))
			defer srv.Close()
			client := tc.client(srv.URL, srv.Client())
			if err := client.delete(context.Background(), "nodes/pve01/qemu/120", form(map[string]string{"purge": "1", "destroy-unreferenced-disks": "1"}), nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBootstrapAvoidsPersistentFirewallPackageConflict(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	for _, forbidden := range []string{"iptables-persistent", "netfilter-persistent save"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("guest bootstrap still contains conflicting firewall persistence component %q", forbidden)
		}
	}
	for _, required := range []string{
		"base_packages=(ca-certificates curl gnupg jq openssl python3 qemu-guest-agent ufw tar iptables)",
		"--simulate install -y --no-install-recommends",
		"/usr/local/sbin/aruba-manager-firewall",
		"aruba-manager-firewall.service",
		"PartOf=docker.service",
		"WantedBy=docker.service",
		"iptables -w 5 -N ARUBA-MANAGER",
		"iptables -w 5 -C DOCKER-USER -j ARUBA-MANAGER",
		"--ctorigdstport \"$https_port\" -s \"$admin_cidr\" -j ACCEPT",
		"--ctorigdstport \"$https_port\" -j DROP",
		// Firmware download: the APs connect TO the VM on one port, open to the AP networks only, in both the host firewall and Docker's chain.
		"ufw allow from \"$ap_cidr\" to any port \"$fw_port\" proto tcp comment 'Aruba Manager firmware download'",
		"--ctorigdstport \"$fw_port\" -j DROP",
		"-A ARUBA-MANAGER -p tcp -m conntrack --ctorigdstport \"\\$fw_port\" -s \"\\$ap_cidr\" -j ACCEPT",
		"'FW_BIND_ADDRESS':sys.argv[2]",
		"'FIRMWARE_PUBLIC_HOST':sys.argv[2]",
		"The GUI port must differ from the firmware port",
		// The optional hosted RADIUS server: UDP from the AP networks only, in both firewalls; built best effort; started only when its image exists.
		"ufw allow from \"$ap_cidr\" to any port \"$radius_auth_port\" proto udp comment 'Aruba Manager RADIUS authentication'",
		"ufw allow from \"$ap_cidr\" to any port \"$radius_acct_port\" proto udp comment 'Aruba Manager RADIUS accounting'",
		"-A ARUBA-MANAGER -p udp -m conntrack --ctorigdstport \"\\$radius_auth_port\" -s \"\\$ap_cidr\" -j ACCEPT",
		"--ctorigdstport \"$radius_auth_port\" -j DROP",
		"'RADIUS_BIND_ADDRESS':sys.argv[2]",
		"docker compose --profile radius --progress plain build",
		"docker image inspect aruba-manager-radius:0.1.4.5",
		"ExecStart=/usr/local/sbin/aruba-manager-up",
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("guest bootstrap missing firewall/package regression marker %q", required)
		}
	}
}

func TestBootstrapAppliesFirewallBeforePublishingContainers(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	firewall := strings.Index(script, "systemctl enable --now aruba-manager-firewall.service")
	services := strings.Index(script, "status services \"Starting PostgreSQL and waiting for database readiness\"")
	if firewall < 0 || services < 0 {
		t.Fatalf("bootstrap is missing firewall or service startup markers")
	}
	if firewall > services {
		t.Fatal("container services are published before the Docker ingress firewall is active")
	}
}

func TestGuestBootstrapShellSyntaxWhenBashAvailable(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available on this build host")
	}
	cmd := exec.Command(bash, "-n")
	cmd.Stdin = strings.NewReader(guestBootstrapScript("instance", "token", 25000, "10.20.30.40"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("guest bootstrap failed bash -n: %v: %s", err, output)
	}
}

func TestBootstrapConfiguresUFWBeforeDocker(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	ufw := strings.Index(script, "status host_firewall \"Applying host management firewall policy\"")
	docker := strings.Index(script, "status docker_repository \"Configuring Docker's signed Ubuntu repository\"")
	if ufw < 0 || docker < 0 {
		t.Fatalf("bootstrap is missing host-firewall or Docker-repository markers")
	}
	if ufw > docker {
		t.Fatal("UFW is configured after Docker setup; host policy must be established first")
	}
}

func TestBootstrapAllowsAndLaterRemovesTemporaryStatusPort(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	for _, required := range []string{
		"ufw allow from \"$admin_cidr\" to any port \"$status_port\" proto tcp comment 'Aruba bootstrap status'",
		"ufw --force delete allow from \"$admin_cidr\" to any port \"$status_port\" proto tcp",
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("bootstrap status firewall lifecycle missing %q", required)
		}
	}
}

func TestBootstrapUsesOriginalPublishedPortForDockerFirewall(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	if strings.Contains(script, "ARUBA-MANAGER -p tcp --dport \"$https_port\"") {
		t.Fatal("DOCKER-USER policy matches the post-DNAT container port instead of the original published port")
	}
	if !strings.Contains(script, "-m conntrack --ctorigdstport \"$https_port\"") {
		t.Fatal("DOCKER-USER policy must match the original published HTTPS port")
	}
}

func TestBootstrapRefreshesStatusHeartbeatDuringLongCommands(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	if !strings.Contains(script, "heartbeat_status") || !strings.Contains(script, `write_status "$current_stage" "$current_message"`) {
		t.Fatal("long-running first-boot commands must refresh the trusted status heartbeat")
	}
}

func TestImageLockingResolvesManifestsWithoutPullingLayers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "app-source", "scripts", "lock-images.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if !strings.Contains(script, "docker buildx imagetools inspect") {
		t.Fatal("image locking must resolve remote manifests")
	}
	if strings.Contains(script, "\ndocker pull ") || strings.Contains(script, "\ntimeout --foreground 12m docker pull ") {
		t.Fatal("image locking must not pre-pull layers before BuildKit")
	}
}

func TestFirstBootTimeoutSupportsSlowAlphaBuilds(t *testing.T) {
	if firstBootTimeout != 120*time.Minute {
		t.Fatalf("unexpected first-boot timeout: %s", firstBootTimeout)
	}
}

func TestInstallValidationNormalizesAndRejectsReservedAddresses(t *testing.T) {
	req := validRequest(t)
	req.VMIPCIDR = "10.20.30.040/24"
	// Go's IP parser intentionally rejects ambiguous leading-zero IPv4 forms.
	if _, err := validateInstallRequest(&req); err == nil {
		t.Fatal("ambiguous IPv4 notation should be rejected")
	}

	req = validRequest(t)
	req.Gateway = "10.20.30.40"
	if _, err := validateInstallRequest(&req); err == nil || !strings.Contains(err.Error(), "same address") {
		t.Fatalf("VM address used as gateway should be rejected, got %v", err)
	}

	req = validRequest(t)
	req.Gateway = "10.20.30.255"
	if _, err := validateInstallRequest(&req); err == nil || !strings.Contains(err.Error(), "broadcast") {
		t.Fatalf("broadcast gateway should be rejected, got %v", err)
	}

	req = validRequest(t)
	req.LinuxAdminUser = "root"
	if _, err := validateInstallRequest(&req); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved Linux administrator should be rejected, got %v", err)
	}

	req = validRequest(t)
	req.Timezone = "Not/A_Real_Zone"
	if _, err := validateInstallRequest(&req); err == nil || !strings.Contains(err.Error(), "unknown IANA") {
		t.Fatalf("unknown timezone should be rejected, got %v", err)
	}

	req = validRequest(t)
	req.DNSServers = []string{" 10.20.30.10 "}
	req.APAllowedCIDRs = []string{"10.50.20.99/24", "10.50.20.0/24"}
	req.AdminAccessCIDR = "10.20.30.99/24"
	if _, err := validateInstallRequest(&req); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(req.DNSServers, ","); got != "10.20.30.10" {
		t.Fatalf("DNS normalization failed: %q", got)
	}
	if got := strings.Join(req.APAllowedCIDRs, ","); got != "10.50.20.0/24" {
		t.Fatalf("AP CIDR normalization/deduplication failed: %q", got)
	}
	if req.AdminAccessCIDR != "10.20.30.0/24" {
		t.Fatalf("administrator CIDR normalization failed: %q", req.AdminAccessCIDR)
	}
}

func TestRandomStatusPortNeverUsesExcludedApplicationPort(t *testing.T) {
	for i := 0; i < 512; i++ {
		port, err := randomStatusPort(22000, 28765, 39999)
		if err != nil {
			t.Fatal(err)
		}
		if port < 22000 || port >= 40000 {
			t.Fatalf("status port outside expected range: %d", port)
		}
		switch port {
		case 22000, 28765, 39999:
			t.Fatalf("status port used an excluded port: %d", port)
		}
	}
}

func TestBootstrapBoundsAndHeartbeatsDatabaseStartup(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	required := []string{
		`run_with_heartbeat "PostgreSQL container creation and startup" 12m`,
		`docker compose up -d --no-build db`,
		`for attempt in $(seq 1 180)`,
		`(( attempt % 6 == 0 )) && heartbeat_status`,
		`TimeoutStartSec=15min`,
		`TimeoutStopSec=5min`,
	}
	for _, value := range required {
		if !strings.Contains(script, value) {
			t.Fatalf("bootstrap script is missing database startup safeguard %q", value)
		}
	}
}

func TestBootstrapStreamsVerifiedImageBundleFromReadOnlyPayload(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	if !strings.Contains(script, `image_bundle_path="$payload_root/IMAGES.TGZ"`) {
		t.Fatal("bootstrap must use the image bundle directly from read-only payload media")
	}
	if strings.Contains(script, `install -m 0600 "$payload_root/IMAGES.TGZ"`) ||
		strings.Contains(script, `cp "$payload_root/IMAGES.TGZ"`) {
		t.Fatal("bootstrap must not duplicate a potentially multi-gigabyte image bundle")
	}
	if !strings.Contains(script, `run_with_heartbeat "Prebuilt image archive verification" 20m`) {
		t.Fatal("prebuilt image verification must emit heartbeat updates")
	}
}

func TestBootstrapReadinessIsBoundToReleaseAndInstance(t *testing.T) {
	script := guestBootstrapScript("instance-value", "token", 25000, "10.20.30.40")
	for _, value := range []string{
		`.status == "ready"`,
		`.version == $release`,
		`.instance_id == $instance`,
	} {
		if !strings.Contains(script, value) {
			t.Fatalf("bootstrap readiness check is not identity-bound: missing %q", value)
		}
	}
}

// ---- Outbound proxy and corporate CA support ----

func testCertificatePEM(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: map[bool]string{true: "Test Corporate Root", false: "leaf.example.net"}[isCA]},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestProxyURLValidation(t *testing.T) {
	good := map[string]string{
		"":                                 "",
		"http://proxy.example.net:81":      "http://proxy.example.net:81",
		" HTTP://Proxy.Example.NET:8080/ ": "http://proxy.example.net:8080",
		"https://10.1.2.3:3128":            "https://10.1.2.3:3128",
		"http://proxy.example.net":         "http://proxy.example.net",
	}
	for in, want := range good {
		got, err := normalizeProxyURL(in)
		if err != nil || got != want {
			t.Fatalf("normalizeProxyURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"proxy.example.net:81", "ftp://proxy.example.net", "socks5://p:1080",
		"http://user:secret@proxy.example.net:81", "http://proxy.example.net/path",
		"http://proxy.example.net:81?x=1", "http://proxy.example.net:99999",
		"http://proxy.example.net;reboot", "http://$(id).example.net", "http://[::1]:3128",
		"http://", "http://-bad-.example.net",
	} {
		if got, err := normalizeProxyURL(bad); err == nil {
			t.Fatalf("normalizeProxyURL(%q) accepted as %q", bad, got)
		}
	}
}

func TestNoProxyValidation(t *testing.T) {
	got, err := normalizeNoProxy([]string{" .Corp.Example.NET ", "10.1.2.3/8", "10.0.0.0/8", "*.svc.example.net", "192.0.2.10", ""})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".corp.example.net", "10.0.0.0/8", "*.svc.example.net", "192.0.2.10"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("normalizeNoProxy = %v, want %v", got, want)
	}
	for _, bad := range []string{"a b", "host;reboot", "$(id)", "::1", "fe80::/10", "*", "-x.example.net"} {
		if _, err := normalizeNoProxy([]string{bad}); err == nil {
			t.Fatalf("normalizeNoProxy accepted %q", bad)
		}
	}
	many := make([]string, maxNoProxyEntries+1)
	for i := range many {
		many[i] = fmt.Sprintf("h%d.example.net", i)
	}
	if _, err := normalizeNoProxy(many); err == nil {
		t.Fatal("too many bypass entries accepted")
	}
	if list := guestNoProxy("10.20.30.40", "aruba-manager.example.net", []string{".corp.example.net", "localhost"}); strings.Join(list, ",") != "localhost,127.0.0.1,::1,10.20.30.40,aruba-manager.example.net,.corp.example.net" {
		t.Fatalf("guest bypass list must always cover loopback and the appliance itself: %v", list)
	}
}

func TestInstallValidationProxyAndCorporateCA(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "corp-root.pem")
	bundle := append([]byte("Bag Attributes: exported by a Windows tool\n"), testCertificatePEM(t, true)...)
	bundle = append(bundle, testCertificatePEM(t, true)...)
	if err := os.WriteFile(ca, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	req := validRequest(t)
	req.HTTPProxy = "HTTP://Proxy.Example.net:81"
	req.NoProxy = []string{".corp.example.net"}
	req.CACertificatePath = ca
	if _, err := validateInstallRequest(&req); err != nil {
		t.Fatal(err)
	}
	if req.HTTPProxy != "http://proxy.example.net:81" || req.caBundleCount != 2 || strings.Contains(req.caBundlePEM, "Bag Attributes") {
		t.Fatalf("proxy/CA not normalized: proxy=%q count=%d", req.HTTPProxy, req.caBundleCount)
	}

	req = validRequest(t)
	req.NoProxy = []string{".corp.example.net"}
	if _, err := validateInstallRequest(&req); err == nil {
		t.Fatal("a bypass list without a proxy must be rejected")
	}

	leaf := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(leaf, testCertificatePEM(t, false), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyFile, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	der := filepath.Join(dir, "root.cer")
	if err := os.WriteFile(der, []byte{0x30, 0x82, 0x01, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{leaf, keyFile, der, filepath.Join(dir, "missing.pem"), dir} {
		req = validRequest(t)
		req.CACertificatePath = path
		if _, err := validateInstallRequest(&req); err == nil {
			t.Fatalf("CA file %s should be rejected", filepath.Base(path))
		}
	}
}

func TestBootstrapReadinessRequiresTheGUIPage(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	health := strings.Index(script, `status health "Waiting for Aruba Manager health checks"`)
	gui := strings.Index(script, `"https://${app_ip}:${https_port}/" 2>/dev/null)"`)
	marker := strings.Index(script, `grep -q 'Aruba Standalone Manager' <<<"$gui_page"`)
	again := strings.Index(script, `--output /dev/null "https://${app_ip}:${https_port}/readyz"`)
	ready := strings.Index(script, "      ready=true\n      break")
	complete := strings.Index(script, `status complete "Aruba Manager is ready"`)
	if !(health >= 0 && health < gui && gui < marker && marker < again && again < ready && ready < complete) {
		t.Fatalf("readiness must require /readyz, the GUI page, and /readyz again before completing (health=%d gui=%d marker=%d again=%d ready=%d complete=%d)", health, gui, marker, again, ready, complete)
	}
}

// Executes the guest's real health-check loop with a stubbed curl so the GUI
// acceptance gate is exercised, including the v0.1.4.14 failure signature
// (/readyz fine, GUI request wedges the API, /readyz then stops answering).
func TestBootstrapHealthLoopAcceptsOnlyAFullyServingApplication(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("guest shell semantics are exercised on Unix build hosts only")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available on this build host")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not available on this build host")
	}
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	start := strings.Index(script, `status health "Waiting for Aruba Manager health checks"`)
	end := strings.Index(script, `printf '%s\n' "$readiness_json" >/var/lib/aruba-manager-installer/health.json`)
	if start < 0 || end < start {
		t.Fatal("health-check section not found in the guest bootstrap script")
	}
	prelude := `set -Eeuo pipefail
status() { :; }
heartbeat_status() { :; }
sleep() { :; }
docker() { :; }
curl() {
  local url="${@: -1}"
  case "$url" in
    */readyz)
      if [[ "$STUB_MODE" == wedge && -e "$STUB_STATE" ]]; then return 28; fi
      printf '%s' '{"status":"ready","version":"` + appRelease + `","instance_id":"abc123"}'
      ;;
    *)
      case "$STUB_MODE" in
        gui503) return 22 ;;
        wrongpage) printf '%s' '<title>some other service</title>' ;;
        wedge) : >"$STUB_STATE"; printf '%s' '<title>Aruba Standalone Manager</title>' ;;
        *) printf '%s' '<title>Aruba Standalone Manager</title>' ;;
      esac
      ;;
  esac
}
app_ip=10.20.30.40; https_port=8443; release='` + appRelease + `'; instance_id=abc123
`
	run := func(mode string) (string, string, error) {
		cmd := exec.Command(bash, "-c", prelude+script[start:end]+"\necho \"RESULT ready=$ready\"\n")
		cmd.Env = append(os.Environ(), "STUB_MODE="+mode, "STUB_STATE="+filepath.Join(t.TempDir(), "gui-requested"))
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	stdout, stderr, err := run("ok")
	if err != nil || !strings.Contains(stdout, "RESULT ready=true") {
		t.Fatalf("a fully serving application was rejected: err=%v stdout=%q stderr=%q", err, stdout, stderr)
	}
	for _, mode := range []string{"gui503", "wrongpage", "wedge"} {
		stdout, stderr, err := run(mode)
		if err == nil || strings.Contains(stdout, "ready=true") {
			t.Fatalf("mode %s: installation was accepted although the GUI is not served correctly: stdout=%q", mode, stdout)
		}
		if !strings.Contains(stderr, "web GUI page (GET /) is not served correctly") {
			t.Fatalf("mode %s: failure does not explain the GUI problem: %q", mode, stderr)
		}
	}
}

func TestBootstrapConfigCarriesProxyOnlyWhenSet(t *testing.T) {
	cfg := testBootstrapConfig()
	raw, _ := json.Marshal(cfg)
	for _, key := range []string{"http_proxy", "no_proxy", "ca_bundle_pem"} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("direct-internet configuration must not carry %s", key)
		}
	}
	cfg.HTTPProxy = "http://proxy.example.net:81"
	cfg.NoProxy = guestNoProxy(cfg.AppIP, cfg.AppHostname, nil)
	cfg.CABundlePEM = string(testCertificatePEM(t, true))
	raw, _ = json.Marshal(cfg)
	for _, key := range []string{`"http_proxy":"http://proxy.example.net:81"`, `"no_proxy":[`, `"ca_bundle_pem":"-----BEGIN CERTIFICATE-----`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("bootstrap configuration is missing %s", key)
		}
	}
}

func TestBootstrapConfiguresProxyBeforeFirstNetworkUse(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	payload := strings.Index(script, `status payload "Locating`)
	proxy := strings.Index(script, `status network_proxy "Configuring outbound proxy`)
	apt := strings.Index(script, `status apt_update "Updating Ubuntu package metadata"`)
	docker := strings.Index(script, `status docker_install`)
	if payload < 0 || proxy < 0 || apt < 0 || docker < 0 || !(payload < proxy && proxy < apt && apt < docker) {
		t.Fatalf("proxy/CA must be configured after locating the payload and before the first apt-get/Docker use (payload=%d proxy=%d apt=%d docker=%d)", payload, proxy, apt, docker)
	}
	for _, needle := range []string{
		"/etc/apt/apt.conf.d/95aruba-manager-proxy",
		"/etc/systemd/system/docker.service.d/aruba-manager-proxy.conf",
		"update-ca-certificates",
		`install -m 0600 "$corporate_ca_bundle" secrets/build_ca.pem`,
		`docker compose --progress plain build "${build_proxy_args[@]}"`,
		`curl --insecure --noproxy '*' --fail --silent --max-time 5 "https://${app_ip}:${https_port}/readyz"`,
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("bootstrap is missing %q", needle)
		}
	}
	// Proxy settings must never reach application containers (AP traffic).
	for _, forbidden := range []string{".docker/config.json", `"proxies"`, "docker compose up -d --no-build -e"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("bootstrap must not inject proxy settings into runtime containers (%q)", forbidden)
		}
	}
}

func extractPythonHeredoc(t *testing.T, script, tag string) string {
	t.Helper()
	start := strings.Index(script, "<<'"+tag+"'\n")
	if start < 0 {
		t.Fatalf("heredoc %s not found", tag)
	}
	start += len("<<'" + tag + "'\n")
	end := strings.Index(script[start:], "\n"+tag+"\n")
	if end < 0 {
		t.Fatalf("heredoc %s not terminated", tag)
	}
	return script[start : start+end+1]
}

// usablePython returns a Python 3 interpreter that actually runs, or skips the test.
// Finding the name on PATH is not enough: on Windows, "python3" is commonly the
// Microsoft Store alias stub, which is found by LookPath but only prints "Python was
// not found" and exits 9009. Each candidate is therefore executed before it is trusted.
func usablePython(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := exec.CommandContext(ctx, path, "-c", "import sys; print(sys.version_info[0])").Output()
		cancel()
		if err == nil && strings.TrimSpace(string(out)) == "3" {
			return path
		}
	}
	t.Skip("no working Python 3 interpreter is available on this build host")
	return ""
}

func TestGuestProxyParserRejectsHostileConfiguration(t *testing.T) {
	python := usablePython(t)
	parser := extractPythonHeredoc(t, guestBootstrapScript("instance", "token", 25000, "10.20.30.40"), "PYPROXY")
	run := func(cfg map[string]any) (string, error) {
		raw, _ := json.Marshal(cfg)
		path := filepath.Join(t.TempDir(), "APP.CFG")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(python, "-I", "-", path)
		cmd.Stdin = strings.NewReader(parser)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(map[string]any{})
	if err != nil || !strings.Contains(out, "proxy_url=''") || !strings.Contains(out, "ca_count=0") {
		t.Fatalf("direct-internet configuration: %v %s", err, out)
	}
	out, err = run(map[string]any{"http_proxy": "http://proxy.example.net:81", "no_proxy": []string{"localhost", "10.20.30.40", ".corp.example.net"}})
	if err != nil || !strings.Contains(out, "proxy_url=http://proxy.example.net:81") || !strings.Contains(out, "no_proxy_csv=localhost,10.20.30.40,.corp.example.net") {
		t.Fatalf("proxy configuration: %v %s", err, out)
	}
	for _, hostile := range []map[string]any{
		{"http_proxy": "http://p.example.net;reboot"},
		{"http_proxy": "http://p.example.net:81$(id)"},
		{"http_proxy": "http://p.example.net", "no_proxy": []string{"a b"}},
		{"http_proxy": "http://p.example.net", "no_proxy": []string{"x';id;'"}},
		{"ca_bundle_pem": "not a certificate"},
		{"http_proxy": 42},
	} {
		if out, err := run(hostile); err == nil {
			t.Fatalf("guest parser accepted hostile configuration %v: %s", hostile, out)
		}
	}
}
