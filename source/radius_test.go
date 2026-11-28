package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// writeRadiusImage writes a stand-in for the shipped RADIUS image (the code only checks size and SHA-256) and, unless sidecar is "", its checksum file.
func writeRadiusImage(t *testing.T, dir string, content []byte, sidecar string) string {
	t.Helper()
	path := filepath.Join(dir, "aruba-manager-radius-amd64.tar.gz")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if sidecar != "" {
		if err := os.WriteFile(path+".sha256", []byte(sidecar), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func digestOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func TestRadiusTempPasswordIsTypableAndRandom(t *testing.T) {
	seen := map[string]bool{}
	allowed := regexp.MustCompile(`^[ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789]{14}$`)
	for i := 0; i < 50; i++ {
		password, err := randomRadiusTempPassword()
		if err != nil {
			t.Fatal(err)
		}
		if !allowed.MatchString(password) {
			t.Fatalf("temporary RADIUS password %q has look-alike or punctuation characters, or the wrong length", password)
		}
		seen[password] = true
	}
	if len(seen) < 49 {
		t.Fatal("temporary RADIUS passwords repeat: the generator is not random")
	}
}

func TestPackagedRadiusImageIsOptionalButNeverTrustedUnverified(t *testing.T) {
	t.Setenv("ARUBA_MANAGER_RADIUS_IMAGE", "")
	root := t.TempDir()
	appSource := filepath.Join(root, "app-source")
	prebuilt := filepath.Join(root, "prebuilt")
	for _, dir := range []string{appSource, prebuilt} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if image, err := locatePrebuiltRadiusImage(appSource); err != nil || image != nil {
		t.Fatalf("a package without a RADIUS image must simply have none, got %v, %v", image, err)
	}
	content := bytes.Repeat([]byte("radius-image-layer "), 200)
	writeRadiusImage(t, prebuilt, content, digestOf(content)+"  aruba-manager-radius-amd64.tar.gz\n")
	image, err := locatePrebuiltRadiusImage(appSource)
	if err != nil || image == nil || image.SHA256 != digestOf(content) || image.Size != int64(len(content)) {
		t.Fatalf("a verified image must be found with its digest and size, got %+v, %v", image, err)
	}
	writeRadiusImage(t, prebuilt, content, strings.Repeat("0", 64)+"  aruba-manager-radius-amd64.tar.gz\n")
	if _, err := locatePrebuiltRadiusImage(appSource); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("a wrong checksum must be fatal, not a quiet fallback to a download: %v", err)
	}
	writeRadiusImage(t, prebuilt, content, "")
	if _, err := locatePrebuiltRadiusImage(appSource); err == nil {
		t.Fatal("an image without its checksum file must be refused")
	}
	writeRadiusImage(t, prebuilt, content, digestOf(content)+"  some-other-file.tar.gz\n")
	if _, err := locatePrebuiltRadiusImage(appSource); err == nil {
		t.Fatal("a checksum file that names another file must be refused")
	}
	t.Setenv("ARUBA_MANAGER_RADIUS_IMAGE", filepath.Join(root, "missing.tar.gz"))
	if _, err := locatePrebuiltRadiusImage(appSource); err == nil {
		t.Fatal("an explicitly named image that does not exist must be an error")
	}
}

func TestBootstrapISOCarriesTheShippedRadiusImageAndTheTemporaryUser(t *testing.T) {
	req := validRequest(t)
	publicKey, err := readPublicKey(req.SSHPublicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("radius-image-layer "), 300)
	dir := t.TempDir()
	path := writeRadiusImage(t, dir, content, digestOf(content)+"  aruba-manager-radius-amd64.tar.gz\n")
	t.Setenv("ARUBA_MANAGER_RADIUS_IMAGE", path)
	cfg := bootstrapConfig{SchemaVersion: 1, Release: appRelease, InstanceID: "0123456789abcdef0123456789abcdef", AppHostname: req.AppHostname, AppIP: "10.20.30.40", HTTPSPort: req.HTTPSPort,
		APAllowedCIDRs: req.APAllowedCIDRs, AdminAccessCIDR: req.AdminAccessCIDR, AdminUsername: req.AdminUsername, BootstrapPassword: "Temporary-Test-Password!123", Timezone: req.Timezone,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339), RadiusTempUsername: radiusTempUsername, RadiusTempPassword: "Abcdefghjk2345", RadiusTempDays: radiusTempDays}
	iso := filepath.Join(t.TempDir(), "bootstrap.iso")
	if err := buildBootstrapISO(iso, filepath.Join("..", "app-source"), cfg, req, publicKey, "Console-Only-Test-Password!2026", "02:00:00:12:34:56"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(iso)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"RADIUS.TGZ", `"radius_image_sha256":"` + digestOf(content) + `"`, `"radius_temp_username":"wifi-test"`, `"radius_temp_password":"Abcdefghjk2345"`, `"radius_temp_days":14`} {
		if !bytes.Contains(raw, []byte(expected)) {
			t.Fatalf("bootstrap ISO is missing %q", expected)
		}
	}
	if !bytes.Contains(raw, content[:64]) {
		t.Fatal("the RADIUS image itself is not on the payload media")
	}
	t.Setenv("ARUBA_MANAGER_RADIUS_IMAGE", "")
	t.Setenv("HOME", t.TempDir())
}

func TestGuestLoadsTheShippedRadiusImageAfterChecksAndCreatesTheTemporaryUserWithoutExposingItsPassword(t *testing.T) {
	script := guestBootstrapScript("instance", "token", 25000, "10.20.30.40")
	for _, required := range []string{
		`radius_image_path="$payload_root/RADIUS.TGZ"`,
		`"$(stat -c '%s' "$radius_image_path")" == "$radius_image_size"`,
		`sha256sum -c -`,
		`docker load --input "$radius_image_path"`,
		`docker image inspect aruba-manager-radius:0.1.4.5`,
		`The shipped RADIUS server image failed its size or checksum check and was NOT used`,
		`if [[ "$radius_ready" != "true" ]]; then`, // the build from Docker Hub is only the fallback
		`docker compose --profile radius --progress plain build`,
		`docker compose exec -T api /venv/bin/python -m app.radius_seed "$app_hostname" "$radius_temp_username" "$radius_temp_days"`,
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("guest bootstrap is missing %q", required)
		}
	}
	// the password travels on standard input only, is never echoed, and is cleared before the configuration file is shredded
	if !strings.Contains(script, `printf '%s\n' "$radius_temp_password" | docker compose exec -T api`) {
		t.Fatal("the temporary password must reach the seed step on standard input")
	}
	cleared := strings.Index(script, `radius_temp_password=""`)
	shred := strings.Index(script, `shred -u /var/lib/aruba-manager-installer/APP.CFG`)
	if cleared < 0 || shred < 0 || cleared > shred {
		t.Fatal("the temporary password must be cleared from memory before the configuration file is shredded")
	}
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "radius_temp_password") && (strings.HasPrefix(trimmed, "echo") || strings.HasPrefix(trimmed, "status ") || strings.HasPrefix(trimmed, "console_note") || strings.Contains(trimmed, "logger")) {
			t.Fatalf("the temporary password is written to a log or console line: %s", trimmed)
		}
	}
	if strings.Contains(script, "set -x") {
		t.Fatal("tracing would write the password to the log")
	}
	seed := strings.Index(script, "app.radius_seed")
	ready := strings.Index(script, `printf '%s\n' "$readiness_json"`)
	if seed < 0 || ready < 0 || seed > ready {
		t.Fatal("the seed step must run after the application is ready and before the result files are written")
	}
}

func TestRecoveryNoteAndResultCarryTheTemporaryRadiusUser(t *testing.T) {
	result := &InstallResult{Status: "installing", VMID: 777, VMName: "aruba-manager", ApplicationURL: "https://aruba-manager.example.net:8443/", ApplicationUsername: "admin",
		OneTimeApplicationPassword: "App-Recovery-Test!2026", LinuxAdminUser: "arubaadmin", OneTimeLinuxPassword: "Linux-Console-Test!2026", SSHPrivateKeyPath: `C:\\Temp\\key`,
		RadiusUsername: "wifi-test", OneTimeRadiusPassword: "Abcdefghjk2345", RadiusServer: "10.20.30.40  (UDP 1812 authentication, 1813 accounting)",
		InstanceID: "test-instance", ProductVersion: appRelease, CompletedAt: time.Now().UTC().Format(time.RFC3339), ProxmoxCleanupStatus: "pending"}
	app := &App{pendingResult: result, install: &installProcess{running: true}}
	resp := httptest.NewRecorder()
	app.handleRecoveryNote(resp, httptest.NewRequest(http.MethodGet, "/api/recovery-note", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("recovery note: HTTP %d", resp.Code)
	}
	for _, expected := range []string{"Temporary Wi-Fi (RADIUS) test user: wifi-test", "Temporary Wi-Fi (RADIUS) test password: Abcdefghjk2345", "RADIUS server (hosted on the VM): 10.20.30.40", "expires after 14 days", "install the RADIUS CA certificate"} {
		if !strings.Contains(resp.Body.String(), expected) {
			t.Fatalf("recovery note is missing %q: %s", expected, resp.Body.String())
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"radius_username":"wifi-test"`, `"one_time_radius_password":"Abcdefghjk2345"`, `"radius_server":`} {
		if !strings.Contains(string(encoded), expected) {
			t.Fatalf("the install result JSON the page reads is missing %s", expected)
		}
	}
}

func TestInstallerPageShowsTheTemporaryRadiusUser(t *testing.T) {
	html, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"deploymentRadiusUser", "deploymentRadiusPassword", "deploymentRadiusServer", "successRadius"} {
		if !bytes.Contains(html, []byte(`id="`+id+`"`)) || !bytes.Contains(js, []byte("'"+id+"'")) {
			t.Fatalf("the installer page does not define or register %s", id)
		}
	}
	if !bytes.Contains(js, []byte("d.radius_username")) || !bytes.Contains(js, []byte("d.one_time_radius_password")) {
		t.Fatal("the installer page does not read the temporary RADIUS user from the install result")
	}
}
