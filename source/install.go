package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"
)

var pveNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var userRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)
var hostRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
var dnsLabelRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
var timezoneRE = regexp.MustCompile(`^[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*$`)

type InstallRequest struct {
	PreparationID    string        `json:"preparation_id"`
	AdminClient      *ticketClient `json:"-"`
	Node             string        `json:"node"`
	Pool             string        `json:"pool"`
	StagingStorage   string        `json:"staging_storage"`
	VMStorage        string        `json:"vm_storage"`
	Bridge           string        `json:"bridge"`
	VLAN             int           `json:"vlan"`
	VMID             int           `json:"vm_id"`
	VMName           string        `json:"vm_name"`
	VMIPCIDR         string        `json:"vm_ip_cidr"`
	Gateway          string        `json:"gateway"`
	DNSServers       []string      `json:"dns_servers"`
	SearchDomain     string        `json:"search_domain"`
	AppHostname      string        `json:"app_hostname"`
	HTTPSPort        int           `json:"https_port"`
	APAllowedCIDRs   []string      `json:"ap_allowed_cidrs"`
	AdminAccessCIDR  string        `json:"admin_access_cidr"`
	AdminUsername    string        `json:"admin_username"`
	LinuxAdminUser   string        `json:"linux_admin_user"`
	SSHPublicKeyPath string        `json:"ssh_public_key_path"`
	Timezone         string        `json:"timezone"`
	Cores            int           `json:"cores"`
	MemoryMB         int           `json:"memory_mb"`
	DiskGB           int           `json:"disk_gb"`
	// Optional outbound proxy / corporate trust for the guest's first boot.
	HTTPProxy         string   `json:"http_proxy"`
	NoProxy           []string `json:"no_proxy"`
	CACertificatePath string   `json:"ca_certificate_path"`
	caBundlePEM       string
	caBundleCount     int
}

type InstallResult struct {
	Status                     string   `json:"status"`
	VMID                       int      `json:"vm_id"`
	VMName                     string   `json:"vm_name"`
	ApplicationURL             string   `json:"application_url"`
	ApplicationIP              string   `json:"application_ip"`
	ApplicationUsername        string   `json:"application_username"`
	OneTimeApplicationPassword string   `json:"one_time_application_password,omitempty"`
	OneTimeLinuxPassword       string   `json:"one_time_linux_password,omitempty"`
	RadiusUsername             string   `json:"radius_username,omitempty"`
	OneTimeRadiusPassword      string   `json:"one_time_radius_password,omitempty"`
	RadiusServer               string   `json:"radius_server,omitempty"`
	LinuxAdminUser             string   `json:"linux_admin_user"`
	SSHPrivateKeyPath          string   `json:"ssh_private_key_path"`
	InstanceID                 string   `json:"instance_id"`
	ProductVersion             string   `json:"product_version"`
	CompletedAt                string   `json:"completed_at"`
	Notes                      []string `json:"notes"`
	PreparationID              string   `json:"preparation_id"`
	ProxmoxCleanupStatus       string   `json:"proxmox_cleanup_status"`
	ProxmoxCleanupError        string   `json:"proxmox_cleanup_error,omitempty"`
	InstallationError          string   `json:"installation_error,omitempty"`
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsPrivate()
}
func parsePrivateCIDR(value string, minPrefix int) (*net.IPNet, net.IP, error) {
	value = strings.TrimSpace(value)
	ip, n, err := net.ParseCIDR(value)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid CIDR %q", value)
	}
	if ip.To4() == nil {
		return nil, nil, fmt.Errorf("only IPv4 is supported in this installer")
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones < minPrefix {
		return nil, nil, fmt.Errorf("CIDR %s is too broad; /%d or narrower is required", value, minPrefix)
	}
	if !isPrivateIP(ip) {
		return nil, nil, fmt.Errorf("CIDR %s must be RFC1918 private space", value)
	}
	n.IP = ip.Mask(n.Mask)
	return n, ip, nil
}
func validateDNSName(value string, requireDot bool) error {
	if len(value) < 1 || len(value) > 253 || strings.HasSuffix(value, ".") {
		return fmt.Errorf("DNS name length or trailing dot is invalid")
	}
	labels := strings.Split(value, ".")
	if requireDot && len(labels) < 2 {
		return fmt.Errorf("a fully qualified DNS name is required")
	}
	for _, label := range labels {
		if !dnsLabelRE.MatchString(label) {
			return fmt.Errorf("invalid DNS label %q", label)
		}
	}
	return nil
}

func validateInstallRequest(req *InstallRequest) (net.IP, error) {
	req.Node = strings.TrimSpace(req.Node)
	req.Pool = strings.TrimSpace(req.Pool)
	req.StagingStorage = strings.TrimSpace(req.StagingStorage)
	req.VMStorage = strings.TrimSpace(req.VMStorage)
	req.Bridge = strings.TrimSpace(req.Bridge)
	req.VMName = strings.TrimSpace(req.VMName)
	req.AppHostname = strings.ToLower(strings.TrimSpace(req.AppHostname))
	req.AdminUsername = strings.TrimSpace(req.AdminUsername)
	req.LinuxAdminUser = strings.TrimSpace(req.LinuxAdminUser)
	req.Timezone = strings.TrimSpace(req.Timezone)
	req.SearchDomain = strings.ToLower(strings.TrimSpace(req.SearchDomain))
	req.VMIPCIDR = strings.TrimSpace(req.VMIPCIDR)
	req.Gateway = strings.TrimSpace(req.Gateway)
	req.AdminAccessCIDR = strings.TrimSpace(req.AdminAccessCIDR)
	for label, value := range map[string]string{"node": req.Node, "staging storage": req.StagingStorage, "VM storage": req.VMStorage, "bridge": req.Bridge, "VM name": req.VMName} {
		if !pveNameRE.MatchString(value) {
			return nil, fmt.Errorf("invalid %s", label)
		}
	}
	if req.Pool != "" && !pveNameRE.MatchString(req.Pool) {
		return nil, fmt.Errorf("invalid resource pool")
	}
	if req.VLAN < 0 || req.VLAN > 4094 {
		return nil, fmt.Errorf("VLAN must be 0 or between 1 and 4094")
	}
	if req.VMID != 0 && (req.VMID < 100 || req.VMID > 999999999) {
		return nil, fmt.Errorf("VM ID must be blank/0 or at least 100")
	}
	vmNet, vmIP, err := parsePrivateCIDR(req.VMIPCIDR, 16)
	if err != nil {
		return nil, err
	}
	vmPrefix, _ := vmNet.Mask.Size()
	req.VMIPCIDR = vmIP.String() + "/" + strconv.Itoa(vmPrefix)
	gw := net.ParseIP(req.Gateway)
	if gw == nil || gw.To4() == nil || !vmNet.Contains(gw) {
		return nil, fmt.Errorf("gateway must be an IPv4 address in the VM subnet")
	}
	gw = gw.To4()
	if gw.Equal(vmNet.IP) || gw.Equal(lastIPv4(vmNet)) {
		return nil, fmt.Errorf("gateway cannot be the subnet or broadcast address")
	}
	if gw.Equal(vmIP) {
		return nil, fmt.Errorf("gateway cannot be the same address as the VM")
	}
	req.Gateway = gw.String()
	if vmIP.Equal(vmNet.IP) || vmIP.Equal(lastIPv4(vmNet)) {
		return nil, fmt.Errorf("VM IP cannot be the subnet or broadcast address")
	}
	if len(req.DNSServers) == 0 || len(req.DNSServers) > 3 {
		return nil, fmt.Errorf("provide one to three DNS servers")
	}
	for index, v := range req.DNSServers {
		normalized := strings.TrimSpace(v)
		ip := net.ParseIP(normalized)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("DNS server %q must be a literal IPv4 address", v)
		}
		req.DNSServers[index] = ip.To4().String()
	}
	if !hostRE.MatchString(req.AppHostname) || validateDNSName(req.AppHostname, true) != nil {
		return nil, fmt.Errorf("application hostname must be a valid fully qualified DNS name")
	}
	if req.SearchDomain != "" {
		if err := validateDNSName(req.SearchDomain, false); err != nil {
			return nil, fmt.Errorf("invalid DNS search domain: %w", err)
		}
	}
	if req.HTTPSPort == 0 {
		req.HTTPSPort = 8443
	}
	if req.HTTPSPort < 1024 || req.HTTPSPort > 65535 {
		return nil, fmt.Errorf("HTTPS port must be between 1024 and 65535")
	}
	if len(req.APAllowedCIDRs) == 0 || len(req.APAllowedCIDRs) > 32 {
		return nil, fmt.Errorf("provide one to 32 AP-management CIDRs")
	}
	seenAPCIDRs := make(map[string]struct{}, len(req.APAllowedCIDRs))
	normalizedAPCIDRs := make([]string, 0, len(req.APAllowedCIDRs))
	for _, value := range req.APAllowedCIDRs {
		network, _, parseErr := parsePrivateCIDR(value, 16)
		if parseErr != nil {
			return nil, fmt.Errorf("AP CIDR: %w", parseErr)
		}
		normalized := network.String()
		if _, duplicate := seenAPCIDRs[normalized]; duplicate {
			continue
		}
		seenAPCIDRs[normalized] = struct{}{}
		normalizedAPCIDRs = append(normalizedAPCIDRs, normalized)
	}
	req.APAllowedCIDRs = normalizedAPCIDRs
	adminNetwork, _, err := parsePrivateCIDR(req.AdminAccessCIDR, 8)
	if err != nil {
		return nil, fmt.Errorf("management access CIDR: %w", err)
	}
	req.AdminAccessCIDR = adminNetwork.String()
	if !userRE.MatchString(req.AdminUsername) {
		return nil, fmt.Errorf("invalid application administrator username")
	}
	if !userRE.MatchString(req.LinuxAdminUser) {
		return nil, fmt.Errorf("invalid Linux administrator username")
	}
	switch req.LinuxAdminUser {
	case "root", "ubuntu":
		return nil, fmt.Errorf("Linux administrator username %q is reserved", req.LinuxAdminUser)
	}
	if req.Timezone == "" || len(req.Timezone) > 80 || strings.Contains(req.Timezone, "..") || !timezoneRE.MatchString(req.Timezone) {
		return nil, fmt.Errorf("invalid time zone")
	}
	if _, err := time.LoadLocation(req.Timezone); err != nil {
		return nil, fmt.Errorf("unknown IANA time zone %q", req.Timezone)
	}
	if req.Cores == 0 {
		req.Cores = 4
	}
	if req.Cores < 2 || req.Cores > 64 {
		return nil, fmt.Errorf("vCPU count must be between 2 and 64")
	}
	if req.MemoryMB == 0 {
		req.MemoryMB = 8192
	}
	if req.MemoryMB < 4096 || req.MemoryMB > 262144 {
		return nil, fmt.Errorf("memory must be between 4096 and 262144 MB")
	}
	if req.DiskGB == 0 {
		req.DiskGB = 64
	}
	if req.DiskGB < 32 || req.DiskGB > 2048 {
		return nil, fmt.Errorf("disk size must be between 32 and 2048 GB")
	}
	if strings.TrimSpace(req.SSHPublicKeyPath) == "" {
		return nil, fmt.Errorf("SSH public-key file is required")
	}
	if _, err := readPublicKey(req.SSHPublicKeyPath); err != nil {
		return nil, fmt.Errorf("SSH public key: %w", err)
	}
	proxyURL, err := normalizeProxyURL(req.HTTPProxy)
	if err != nil {
		return nil, err
	}
	req.HTTPProxy = proxyURL
	noProxy, err := normalizeNoProxy(req.NoProxy)
	if err != nil {
		return nil, err
	}
	if len(noProxy) > 0 && req.HTTPProxy == "" {
		return nil, fmt.Errorf("a proxy bypass list was provided without a proxy URL")
	}
	req.NoProxy = noProxy
	req.CACertificatePath = strings.TrimSpace(req.CACertificatePath)
	req.caBundlePEM, req.caBundleCount, err = loadCABundle(req.CACertificatePath)
	if err != nil {
		return nil, err
	}
	return vmIP, nil
}
func lastIPv4(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	out := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		out[i] = ip[i] | ^n.Mask[i]
	}
	return out
}
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func randomMAC() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[0] = (b[0] | 2) & 0xfe
	return net.HardwareAddr(b).String(), nil
}

func randomStatusPort(excluded ...int) (int, error) {
	// Use an unprivileged high port for the temporary, token-protected first-boot
	// status endpoint. Avoid the configured application port so the status
	// listener can never prevent the HTTPS service from binding.
	blocked := make(map[int]struct{}, len(excluded))
	for _, port := range excluded {
		blocked[port] = struct{}{}
	}
	for attempt := 0; attempt < 128; attempt++ {
		n, err := rand.Int(rand.Reader, big.NewInt(18000))
		if err != nil {
			return 0, err
		}
		port := 22000 + int(n.Int64())
		if _, exists := blocked[port]; !exists {
			return port, nil
		}
	}
	return 0, fmt.Errorf("could not allocate a temporary bootstrap status port")
}

func (a *App) handleInstall(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req InstallRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, 400, err)
		return
	}
	a.mu.Lock()
	prep := a.prepared
	if prep == nil || prep.ID != strings.TrimSpace(req.PreparationID) {
		a.mu.Unlock()
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("Proxmox preparation is missing; return to the preparation page"))
		return
	}
	if prep.Used {
		a.mu.Unlock()
		writeAPIError(w, http.StatusConflict, fmt.Errorf("this Proxmox preparation has already been used"))
		return
	}
	if time.Now().After(prep.SessionExpiresAt) {
		a.mu.Unlock()
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("the Proxmox administrator session expired; sign in and confirm the preparation again"))
		return
	}
	req.AdminClient = prep.AdminClient
	req.Node = prep.Node
	req.Pool = prep.Pool
	req.StagingStorage = prep.StagingStorage
	req.VMStorage = prep.VMStorage
	req.Bridge = prep.Bridge
	prep.Used = true
	a.mu.Unlock()
	if _, err := validateInstallRequest(&req); err != nil {
		a.mu.Lock()
		prep.Used = false
		a.mu.Unlock()
		writeAPIError(w, 400, err)
		return
	}
	a.mu.Lock()
	if a.install != nil && a.install.running {
		prep.Used = false
		a.mu.Unlock()
		writeAPIError(w, 409, fmt.Errorf("an installation is already running"))
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.install = &installProcess{cancel: cancel, running: true, startedAt: time.Now()}
	a.lastResult = nil
	a.pendingResult = nil
	a.mu.Unlock()
	go func() {
		result, installErr := a.runInstall(ctx, req)
		a.publish(Event{Type: "progress", Phase: "cleanup", Level: "info", Message: "Closing and erasing the ephemeral Proxmox administrator session"})
		cleanupErr := a.cleanupPrepared(context.Background(), prep)
		if cleanupErr == nil {
			a.releaseAdminSession(prep.AdminSessionID)
			a.publish(Event{Type: "progress", Phase: "cleanup", Level: "success", Message: "The Proxmox administrator session was closed and erased"})
		} else {
			a.publish(Event{Type: "progress", Phase: "cleanup", Level: "error", Message: cleanupErr.Error()})
		}
		if result != nil {
			result.PreparationID = prep.ID
			if cleanupErr == nil {
				result.ProxmoxCleanupStatus = "complete"
				result.Notes = append(result.Notes, "The installer closed and erased the ephemeral Proxmox administrator session.")
			} else {
				result.ProxmoxCleanupStatus = "attention_required"
				result.ProxmoxCleanupError = cleanupErr.Error()
				result.Notes = append(result.Notes, "Automatic Proxmox session cleanup needs attention. Retry cleanup from the completion page.")
			}
		}
		a.mu.Lock()
		if a.install != nil {
			a.install.running = false
		}
		if installErr == nil {
			a.lastResult = result
			a.pendingResult = nil
		} else if a.pendingResult != nil {
			a.pendingResult.Status = "failed"
			a.pendingResult.InstallationError = installErr.Error()
			a.pendingResult.PreparationID = prep.ID
			if cleanupErr == nil {
				a.pendingResult.ProxmoxCleanupStatus = "complete"
			} else {
				a.pendingResult.ProxmoxCleanupStatus = "attention_required"
				a.pendingResult.ProxmoxCleanupError = cleanupErr.Error()
			}
		}
		a.mu.Unlock()
		if installErr != nil {
			message := installErr.Error()
			if cleanupErr != nil {
				message += "; " + cleanupErr.Error()
			}
			a.publish(Event{Type: "failed", Phase: "failed", Level: "error", Message: message, Data: map[string]any{"preparation_id": prep.ID, "cleanup_error": prep.CleanupError}})
		} else {
			a.publish(Event{Type: "complete", Phase: "complete", Level: "success", Message: "Aruba Manager is ready", Data: result})
		}
	}()
	writeJSON(w, 202, map[string]any{"started": true, "message": "Installation started"})
}

func (a *App) handleCancel(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	a.mu.Lock()
	if a.install != nil && a.install.running {
		a.install.cancel()
		a.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"cancelled": true})
		return
	}
	a.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"cancelled": false})
}
func (a *App) handleRecoveryNote(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	a.mu.Lock()
	var result *InstallResult
	if a.lastResult != nil {
		copy := *a.lastResult
		result = &copy
	} else if a.pendingResult != nil {
		copy := *a.pendingResult
		result = &copy
	}
	running := a.install != nil && a.install.running
	a.mu.Unlock()
	if result == nil {
		writeAPIError(w, 404, fmt.Errorf("no deployment credentials are available"))
		return
	}
	generated := result.CompletedAt
	if generated == "" {
		generated = time.Now().UTC().Format(time.RFC3339)
	}
	authorization := "ephemeral Proxmox administrator session (closed and erased)"
	if running {
		authorization = "ephemeral Proxmox administrator session (installation still running; the installer will close and erase it)"
	}
	status := result.Status
	if status == "" {
		status = "installing"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="Aruba-Manager-Recovery-Note.txt"`)
	fmt.Fprintf(w, "Aruba Standalone Manager %s\r\nGenerated: %s\r\nDeployment status: %s\r\n\r\nURL: %s\r\nApplication administrator: %s\r\nOne-time application password: %s\r\nLinux administrator: %s\r\nTemporary Linux console recovery password: %s\r\nSSH private key: %s\r\nRADIUS server (hosted on the VM): %s\r\nTemporary Wi-Fi (RADIUS) test user: %s\r\nTemporary Wi-Fi (RADIUS) test password: %s\r\nVM ID: %d\r\nInstance ID: %s\r\nProxmox authorization: %s\r\nProxmox cleanup: %s\r\nCleanup detail: %s\r\nInstallation error: %s\r\n\r\nApplication login: use the application administrator and one-time application password. The first application login requires a password change.\r\nLinux SSH login: use the Linux administrator and the private key above; SSH password authentication and root login are disabled.\r\nLinux Proxmox console login: use the Linux administrator and temporary Linux console recovery password. Rotate that password after recovery use.\r\nWi-Fi (RADIUS) test user: for 802.1X (PEAP, MS-CHAPv2) on the first SSID you try; it expires after 14 days. Replace it with real users on the RADIUS page, and install the RADIUS CA certificate (download it there) on each device.\r\n\r\nStore this note securely, then delete it after credentials are transferred to the approved password vault.\r\n", result.ProductVersion, generated, status, result.ApplicationURL, result.ApplicationUsername, result.OneTimeApplicationPassword, result.LinuxAdminUser, result.OneTimeLinuxPassword, result.SSHPrivateKeyPath, result.RadiusServer, result.RadiusUsername, result.OneTimeRadiusPassword, result.VMID, result.InstanceID, authorization, result.ProxmoxCleanupStatus, result.ProxmoxCleanupError, result.InstallationError)
}

func (a *App) runInstall(ctx context.Context, req InstallRequest) (result *InstallResult, retErr error) {
	vmIP, err := validateInstallRequest(&req)
	if err != nil {
		return nil, err
	}
	if req.AdminClient == nil {
		return nil, fmt.Errorf("the Proxmox administrator session is unavailable; sign in again")
	}
	var client pveOperator = req.AdminClient
	notify := func(phase, msg string) { a.publish(Event{Type: "progress", Phase: phase, Level: "info", Message: msg}) }

	publicKey, err := readPublicKey(req.SSHPublicKeyPath)
	if err != nil {
		return nil, err
	}
	password, err := randomPassword(28)
	if err != nil {
		return nil, err
	}
	linuxPassword, err := randomConsolePassword()
	if err != nil {
		return nil, err
	}
	radiusPassword, err := randomRadiusTempPassword()
	if err != nil {
		return nil, err
	}
	instanceID, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	statusToken, err := randomHex(24)
	if err != nil {
		return nil, err
	}
	statusPort, err := randomStatusPort(req.HTTPSPort)
	if err != nil {
		return nil, err
	}
	mac, err := randomMAC()
	if err != nil {
		return nil, err
	}
	pending := &InstallResult{
		Status:                     "installing",
		VMID:                       req.VMID,
		VMName:                     req.VMName,
		ApplicationURL:             fmt.Sprintf("https://%s:%d/", req.AppHostname, req.HTTPSPort),
		ApplicationIP:              vmIP.String(),
		ApplicationUsername:        req.AdminUsername,
		OneTimeApplicationPassword: password,
		OneTimeLinuxPassword:       linuxPassword,
		LinuxAdminUser:             req.LinuxAdminUser,
		RadiusUsername:             radiusTempUsername,
		OneTimeRadiusPassword:      radiusPassword,
		RadiusServer:               fmt.Sprintf("%s  (UDP %d authentication, %d accounting)", vmIP.String(), radiusAuthPort, radiusAcctPort),
		SSHPrivateKeyPath:          strings.TrimSuffix(req.SSHPublicKeyPath, ".pub"),
		InstanceID:                 instanceID,
		ProductVersion:             appRelease,
		CompletedAt:                time.Now().UTC().Format(time.RFC3339),
		ProxmoxCleanupStatus:       "pending",
		Notes: []string{
			"The application and Linux recovery credentials were generated before VM creation so they remain available for console troubleshooting.",
			"SSH password authentication and direct root login are disabled.",
			fmt.Sprintf("A temporary Wi-Fi (RADIUS) test user %q was generated and is created on the VM at first boot; it expires after %d days. Use it to try your first 802.1X SSID, then replace it with real users.", radiusTempUsername, radiusTempDays),
		},
	}
	pendingStored := *pending
	a.mu.Lock()
	a.pendingResult = &pendingStored
	a.mu.Unlock()
	pendingEvent := *pending
	a.publish(Event{Type: "credentials", Phase: "credentials", Level: "success", Message: "Deployment recovery credentials generated; save the recovery note now", Data: pendingEvent})

	notify("download", "Locating a packaged or cached Ubuntu 24.04 image before downloading from Canonical")
	var imagePath string
	if a.downloadImageFn != nil {
		imagePath, err = a.downloadImageFn(ctx)
	} else {
		imagePath, err = a.downloadUbuntuImage(ctx)
	}
	if err != nil {
		return nil, err
	}
	notify("prepare", "Preparing the verified Aruba Manager source and NoCloud first-boot configuration")
	cfg := bootstrapConfig{SchemaVersion: 1, Release: appRelease, InstanceID: instanceID, AppHostname: req.AppHostname, AppIP: vmIP.String(), HTTPSPort: req.HTTPSPort, APAllowedCIDRs: req.APAllowedCIDRs, AdminAccessCIDR: req.AdminAccessCIDR, AdminUsername: req.AdminUsername, BootstrapPassword: password, Timezone: req.Timezone, GeneratedAt: time.Now().UTC().Format(time.RFC3339), StatusPort: statusPort, StatusToken: statusToken}
	cfg.RadiusTempUsername, cfg.RadiusTempPassword, cfg.RadiusTempDays = radiusTempUsername, radiusPassword, radiusTempDays
	if req.HTTPProxy != "" {
		cfg.HTTPProxy = req.HTTPProxy
		cfg.NoProxy = guestNoProxy(vmIP.String(), req.AppHostname, req.NoProxy)
	}
	cfg.CABundlePEM = req.caBundlePEM
	isoName := "aruba-manager-bootstrap-" + instanceID[:12] + ".iso"
	isoPath := filepath.Join(a.tempDir, isoName)
	defer os.Remove(isoPath)
	if err := buildBootstrapISO(isoPath, a.appSourceDir, cfg, req, publicKey, linuxPassword, mac); err != nil {
		return nil, fmt.Errorf("create NoCloud bootstrap ISO: %w", err)
	}

	notify("connect", "Validating Proxmox REST API access and deployment resources")
	var version ProxmoxVersion
	if err := client.get(ctx, "version", &version); err != nil {
		return nil, fmt.Errorf("read Proxmox version: %w", err)
	}
	if !strings.HasPrefix(version.Version, "8.") && !strings.HasPrefix(version.Version, "9.") {
		return nil, fmt.Errorf("Proxmox VE %s is outside the reviewed 8.x/9.x deployment range", version.Version)
	}
	var storages []ProxmoxStorage
	if err := client.get(ctx, "nodes/"+url.PathEscape(req.Node)+"/storage", &storages); err != nil {
		return nil, fmt.Errorf("inspect node storage: %w", err)
	}
	if err := validateStorages(storages, req.StagingStorage, req.VMStorage); err != nil {
		return nil, err
	}

	vmid := req.VMID
	if vmid == 0 {
		var next any
		if err := client.get(ctx, "cluster/nextid", &next); err != nil {
			return nil, fmt.Errorf("allocate the next VM ID: %w", err)
		}
		vmid, err = interfaceToInt(next)
		if err != nil {
			return nil, fmt.Errorf("parse the next Proxmox VM ID: %w", err)
		}
	} else if err := verifyVMIDAvailable(ctx, client, vmid); err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.pendingResult != nil && a.pendingResult.InstanceID == instanceID {
		a.pendingResult.VMID = vmid
	}
	a.mu.Unlock()

	imageFileName := "aruba-manager-v0.1.4.5-ubuntu-24.04.qcow2"
	stagedImagePath := filepath.Join(a.tempDir, imageFileName)
	if imagePath != stagedImagePath {
		if err := linkOrCopyFile(imagePath, stagedImagePath); err != nil {
			return nil, fmt.Errorf("stage verified Ubuntu image: %w", err)
		}
	}
	defer os.Remove(stagedImagePath)
	imageStat, err := os.Stat(stagedImagePath)
	if err != nil {
		return nil, err
	}
	isoStat, err := os.Stat(isoPath)
	if err != nil {
		return nil, err
	}
	if err := validateStorageCapacity(storages, req.StagingStorage, req.VMStorage, imageStat.Size()+isoStat.Size(), req.DiskGB); err != nil {
		return nil, err
	}

	uploaded := []string{}
	cleanupUploads := func() {
		for i := len(uploaded) - 1; i >= 0; i-- {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			_ = deleteUploadedVolume(cleanupCtx, client, req.Node, req.StagingStorage, uploaded[i])
			cancel()
		}
	}
	defer cleanupUploads()
	upload := func(path, content string) (string, error) {
		name := filepath.Base(path)
		notify("upload", "Uploading "+name+" to the approved Proxmox staging datastore")
		upid, uploadErr := client.uploadFile(ctx, req.Node, req.StagingStorage, content, path, func(sent, total int64) {
			percent := float64(0)
			if total > 0 {
				percent = float64(sent) * 100 / float64(total)
			}
			a.publish(Event{Type: "progress", Phase: "upload", Level: "info", Message: "Uploading " + name, Current: sent, Total: total, Percent: percent})
		})
		if uploadErr != nil {
			return "", fmt.Errorf("upload %s to staging storage %s: %w. The account needs Datastore.Allocate and Datastore.AllocateSpace on the staging datastore", name, req.StagingStorage, uploadErr)
		}
		if err := client.waitTask(ctx, req.Node, upid, nil); err != nil {
			return "", fmt.Errorf("complete upload of %s: %w", name, err)
		}
		volume := req.StagingStorage + ":" + content + "/" + name
		uploaded = append(uploaded, volume)
		return volume, nil
	}
	imageVol, err := upload(stagedImagePath, "import")
	if err != nil {
		return nil, err
	}
	isoVol, err := upload(isoPath, "iso")
	if err != nil {
		return nil, err
	}

	notify("create", "Creating the dedicated Aruba Manager virtual machine")
	values := buildVMCreateValues(req, vmid, imageVol, isoVol, mac)
	var createUPID string
	if err := client.post(ctx, "nodes/"+url.PathEscape(req.Node)+"/qemu", values, &createUPID); err != nil {
		return nil, fmt.Errorf("create VM %d: %w. Verify VM.Allocate, Datastore.AllocateSpace, and SDN.Use on the selected VM destination, storage, and bridge", vmid, err)
	}
	vmCreated := true
	vmStarted := false
	defer func() {
		if retErr == nil || !vmCreated {
			return
		}
		if !vmStarted {
			if cleanupErr := cleanupFailedVM(client, req.Node, vmid); cleanupErr != nil {
				retErr = fmt.Errorf("%w; automatic cleanup of incomplete VM %d also failed: %v", retErr, vmid, cleanupErr)
			}
			return
		}

		preserveErr := preserveFailedVM(client, req.Node, vmid)
		a.mu.Lock()
		if a.pendingResult != nil && a.pendingResult.InstanceID == instanceID {
			if preserveErr == nil {
				a.pendingResult.Notes = append(a.pendingResult.Notes,
					fmt.Sprintf("VM %d was retained and protected for diagnostics; its one-time bootstrap ISO was detached.", vmid))
			} else {
				a.pendingResult.Notes = append(a.pendingResult.Notes,
					fmt.Sprintf("VM %d was retained for diagnostics, but automatic media detachment/protection needs attention: %v", vmid, preserveErr))
			}
		}
		a.mu.Unlock()
		if preserveErr == nil {
			retErr = fmt.Errorf("%w; VM %d was retained and protected for diagnostics with its bootstrap ISO detached", retErr, vmid)
		} else {
			retErr = fmt.Errorf("%w; VM %d was retained for diagnostics, but secure preservation was incomplete: %v", retErr, vmid, preserveErr)
		}
	}()
	if err := client.waitTask(ctx, req.Node, createUPID, nil); err != nil {
		return nil, fmt.Errorf("finish creation of VM %d: %w", vmid, err)
	}

	var resizeUPID string
	if err := client.put(ctx, fmt.Sprintf("nodes/%s/qemu/%d/resize", url.PathEscape(req.Node), vmid), form(map[string]string{"disk": "scsi0", "size": strconv.Itoa(req.DiskGB) + "G"}), &resizeUPID); err != nil {
		return nil, fmt.Errorf("resize VM %d disk to %d GB: %w. Verify VM.Config.Disk on the new VM", vmid, req.DiskGB, err)
	}
	if err := client.waitTask(ctx, req.Node, resizeUPID, nil); err != nil {
		return nil, fmt.Errorf("finish disk resize for VM %d: %w", vmid, err)
	}

	notify("start", "Starting the VM and installing Aruba Manager from the verified source package")
	var startUPID string
	if err := client.post(ctx, fmt.Sprintf("nodes/%s/qemu/%d/status/start", url.PathEscape(req.Node), vmid), nil, &startUPID); err != nil {
		return nil, fmt.Errorf("start VM %d: %w. Verify VM.PowerMgmt on the new VM", vmid, err)
	}
	if err := client.waitTask(ctx, req.Node, startUPID, nil); err != nil {
		return nil, fmt.Errorf("finish VM %d start task: %w", vmid, err)
	}
	vmStarted = true

	notify("bootstrap", "The VM is installing host prerequisites and loading prebuilt application components where available")
	if a.waitForApplicationFn != nil {
		if err := a.waitForApplicationFn(ctx, vmIP.String(), req.HTTPSPort, instanceID, appRelease, firstBootTimeout, func(msg string) { notify("bootstrap", msg) }); err != nil {
			return nil, err
		}
	} else {
		if err := waitForApplicationDetailed(ctx, client, req.Node, vmid, vmIP.String(), req.HTTPSPort, statusPort, statusToken, instanceID, appRelease, firstBootTimeout, func(level, msg string) {
			a.publish(Event{Type: "progress", Phase: "bootstrap", Level: level, Message: msg})
		}); err != nil {
			return nil, err
		}
	}

	notify("finalize", "Detaching the one-time bootstrap media")
	if err := detachBootstrapISO(ctx, client, req.Node, vmid); err != nil {
		return nil, err
	}
	notify("finalize", "Securely removing staged QCOW2 and bootstrap ISO files from Proxmox")
	for i := len(uploaded) - 1; i >= 0; i-- {
		if err := deleteUploadedVolume(ctx, client, req.Node, req.StagingStorage, uploaded[i]); err != nil {
			return nil, fmt.Errorf("remove staged deployment artifact %s: %w", uploaded[i], err)
		}
	}
	uploaded = nil
	notify("finalize", "Protecting the completed VM against accidental deletion")
	if err := protectVM(ctx, client, req.Node, vmid); err != nil {
		return nil, err
	}
	vmCreated = false
	result = &InstallResult{Status: "ready", VMID: vmid, VMName: req.VMName, ApplicationURL: fmt.Sprintf("https://%s:%d/", req.AppHostname, req.HTTPSPort), ApplicationIP: vmIP.String(), ApplicationUsername: req.AdminUsername, OneTimeApplicationPassword: password, OneTimeLinuxPassword: linuxPassword, RadiusUsername: radiusTempUsername, OneTimeRadiusPassword: radiusPassword, RadiusServer: fmt.Sprintf("%s  (UDP %d authentication, %d accounting)", vmIP.String(), radiusAuthPort, radiusAcctPort), LinuxAdminUser: req.LinuxAdminUser, SSHPrivateKeyPath: strings.TrimSuffix(req.SSHPublicKeyPath, ".pub"), InstanceID: instanceID, ProductVersion: appRelease, CompletedAt: time.Now().UTC().Format(time.RFC3339), Notes: []string{"A temporary Wi-Fi (RADIUS) test user was created; replace it with real users on the RADIUS page.", "Change the application password immediately after first login.", "Import an enterprise TLS certificate before production use.", "Back up /opt/aruba-manager/secrets separately from the database backup.", "The temporary NoCloud ISO was detached and the VM was protected against accidental deletion."}}
	return result, nil
}

func verifyVMIDAvailable(ctx context.Context, client pveOperator, vmid int) error {
	var response any
	path := "cluster/nextid?vmid=" + strconv.Itoa(vmid)
	if err := client.get(ctx, path, &response); err != nil {
		return fmt.Errorf("VM ID %d is already in use or cannot be allocated: %w", vmid, err)
	}
	value, err := interfaceToInt(response)
	if err != nil || value != vmid {
		return fmt.Errorf("Proxmox did not confirm that VM ID %d is available", vmid)
	}
	return nil
}

func validateStorageCapacity(storages []ProxmoxStorage, staging, vm string, uploadBytes int64, diskGB int) error {
	const reserve = int64(1 << 30)
	const minimumVMFree = int64(8 << 30)
	for _, storage := range storages {
		if storage.Active != 1 || storage.Enabled != 1 {
			continue
		}
		if storage.Storage == staging && storage.Avail > 0 && storage.Avail < uploadBytes+reserve {
			return fmt.Errorf("staging storage %s has insufficient free space: need at least %.2f GiB including reserve, available %.2f GiB", staging, float64(uploadBytes+reserve)/(1<<30), float64(storage.Avail)/(1<<30))
		}
		if storage.Storage == vm && storage.Avail > 0 && storage.Avail < minimumVMFree {
			return fmt.Errorf("VM storage %s has less than 8 GiB free; %d GB was requested for the VM", vm, diskGB)
		}
	}
	return nil
}

func cleanupFailedVM(client pveOperator, node string, vmid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	// Best effort: remove protection and the one-time ISO before stopping and
	// deleting the incomplete VM. These operations may be synchronous.
	var updateUPID string
	if err := client.put(ctx, fmt.Sprintf("nodes/%s/qemu/%d/config", url.PathEscape(node), vmid), form(map[string]string{"delete": "ide2", "protection": "0"}), &updateUPID); err == nil {
		_ = client.waitTask(ctx, node, updateUPID, nil)
	}
	var stopUPID string
	if err := client.post(ctx, fmt.Sprintf("nodes/%s/qemu/%d/status/stop", url.PathEscape(node), vmid), nil, &stopUPID); err == nil {
		_ = client.waitTask(ctx, node, stopUPID, nil)
	}
	var deleteUPID string
	if err := client.delete(ctx, fmt.Sprintf("nodes/%s/qemu/%d", url.PathEscape(node), vmid), form(map[string]string{"purge": "1", "destroy-unreferenced-disks": "1"}), &deleteUPID); err != nil {
		return err
	}
	return client.waitTask(ctx, node, deleteUPID, nil)
}

func preserveFailedVM(client pveOperator, node string, vmid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	var failures []error
	if err := detachBootstrapISO(ctx, client, node, vmid); err != nil {
		failures = append(failures, fmt.Errorf("detach bootstrap ISO: %w", err))
	}
	if err := protectVM(ctx, client, node, vmid); err != nil {
		failures = append(failures, fmt.Errorf("protect failed VM: %w", err))
	}
	return errors.Join(failures...)
}

func detachBootstrapISO(ctx context.Context, client pveOperator, node string, vmid int) error {
	path := fmt.Sprintf("nodes/%s/qemu/%d/config", url.PathEscape(node), vmid)
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		var updateUPID string
		if err := client.put(ctx, path, form(map[string]string{"delete": "ide2"}), &updateUPID); err != nil {
			lastErr = err
		} else if err := client.waitTask(ctx, node, updateUPID, nil); err != nil {
			lastErr = err
		} else {
			var config map[string]any
			if err := client.get(ctx, path, &config); err != nil {
				lastErr = err
			} else {
				ide2, hasIDE2 := config["ide2"]
				ide2Text := strings.TrimSpace(fmt.Sprint(ide2))
				if !hasIDE2 || ide2Text == "" || ide2Text == "none" || ide2Text == "<nil>" {
					return nil
				}
				lastErr = fmt.Errorf("verification reported ide2=%q", ide2Text)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * 2 * time.Second):
		}
	}
	return fmt.Errorf("detach one-time bootstrap ISO from VM %d after three attempts: %w", vmid, lastErr)
}

func protectVM(ctx context.Context, client pveOperator, node string, vmid int) error {
	path := fmt.Sprintf("nodes/%s/qemu/%d/config", url.PathEscape(node), vmid)
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		var updateUPID string
		if err := client.put(ctx, path, form(map[string]string{"protection": "1"}), &updateUPID); err != nil {
			lastErr = err
		} else if err := client.waitTask(ctx, node, updateUPID, nil); err != nil {
			lastErr = err
		} else {
			var config map[string]any
			if err := client.get(ctx, path, &config); err != nil {
				lastErr = err
			} else {
				protectionText := strings.ToLower(strings.TrimSpace(fmt.Sprint(config["protection"])))
				if protectionText == "1" || protectionText == "true" {
					return nil
				}
				lastErr = fmt.Errorf("verification reported protection=%q", protectionText)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * 2 * time.Second):
		}
	}
	return fmt.Errorf("protect VM %d after three attempts: %w", vmid, lastErr)
}

// finalizeVM is retained as a small compatibility helper for focused unit
// tests. The production workflow detaches the ISO, deletes the staged files,
// and only then protects the VM.
func finalizeVM(ctx context.Context, client pveOperator, node string, vmid int) error {
	if err := detachBootstrapISO(ctx, client, node, vmid); err != nil {
		return err
	}
	return protectVM(ctx, client, node, vmid)
}

func deleteUploadedVolume(ctx context.Context, client pveOperator, node, storage, volume string) error {
	path := "nodes/" + url.PathEscape(node) + "/storage/" + url.PathEscape(storage) + "/content/" + url.PathEscape(volume)
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		var upid string
		err := client.delete(ctx, path, nil, &upid)
		if err == nil {
			if err = client.waitTask(ctx, node, upid, nil); err == nil {
				return nil
			}
		}
		if err != nil && strings.Contains(err.Error(), "HTTP 404") {
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * time.Second):
		}
	}
	return fmt.Errorf("delete uploaded volume %s after three attempts: %w", volume, lastErr)
}

func buildVMCreateValues(req InstallRequest, vmid int, imageVol, isoVol, mac string) url.Values {
	net0 := "virtio=" + mac + ",bridge=" + req.Bridge
	if req.VLAN > 0 {
		net0 += ",tag=" + strconv.Itoa(req.VLAN)
	}
	return form(map[string]string{
		"vmid": strconv.Itoa(vmid), "name": req.VMName, "pool": req.Pool, "description": "Aruba Standalone Manager v0.1.4.5 - source bootstrap appliance", "ostype": "l26", "machine": "q35", "bios": "seabios", "cpu": "x86-64-v2-AES", "sockets": "1", "cores": strconv.Itoa(req.Cores), "memory": strconv.Itoa(req.MemoryMB), "balloon": "0", "scsihw": "virtio-scsi-single", "scsi0": req.VMStorage + ":0,import-from=" + imageVol + ",discard=on,ssd=1,iothread=1", "ide2": isoVol + ",media=cdrom", "boot": "order=scsi0", "net0": net0, "agent": "enabled=1,fstrim_cloned_disks=1", "serial0": "socket", "vga": "std", "onboot": "1", "startup": "order=20,up=30", "protection": "0",
	})
}

func validateStorages(storages []ProxmoxStorage, staging, vm string) error {
	foundStage := false
	foundVM := false
	for _, storage := range storages {
		if storage.Active != 1 || storage.Enabled != 1 {
			continue
		}
		content := parseContentSet(storage.Content)
		if storage.Storage == staging {
			foundStage = true
			if storage.Type != "dir" {
				return fmt.Errorf("staging storage %s must be a directory datastore; detected type %s", staging, storage.Type)
			}
			for _, need := range []string{"import", "iso"} {
				if !content[need] {
					return fmt.Errorf("staging storage %s must allow %s content", staging, need)
				}
			}
		}
		if storage.Storage == vm {
			foundVM = true
			if !content["images"] {
				return fmt.Errorf("VM storage %s does not permit images content", vm)
			}
		}
	}
	if !foundStage {
		return fmt.Errorf("staging storage %s is not active on the selected node", staging)
	}
	if !foundVM {
		return fmt.Errorf("VM storage %s is not active on the selected node", vm)
	}
	return nil
}
func interfaceToInt(v any) (int, error) {
	switch x := v.(type) {
	case string:
		return strconv.Atoi(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < math.MinInt || x > math.MaxInt {
			return 0, fmt.Errorf("value is not an integer")
		}
		return int(x), nil
	default:
		b, _ := json.Marshal(x)
		return strconv.Atoi(strings.Trim(string(b), `"`))
	}
}
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		out.Close()
		if !ok {
			os.Remove(dst)
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}
func linkOrCopyFile(src, dst string) error {
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	return copyFile(src, dst)
}

func waitForApplication(ctx context.Context, ip string, port int, instance, release string, timeout time.Duration, notify func(string)) error {
	return waitForApplicationDetailed(ctx, nil, "", 0, ip, port, 0, "", instance, release, timeout, func(_ string, message string) {
		if notify != nil {
			notify(message)
		}
	})
}

// guiPageMarker is text that the packaged single-page GUI (its <title>) always contains.
const guiPageMarker = "Aruba Standalone Manager"

// readyPollInterval is how often the external wait re-probes the appliance.
// It is a variable only so tests do not have to sleep for real intervals.
var readyPollInterval = 8 * time.Second

func fetchForReadiness(ctx context.Context, client *http.Client, target string, limit int64) (int, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, "", nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return resp.StatusCode, resp.Header.Get("Content-Type"), raw, err
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), raw, nil
}

func readyzMatches(status int, raw []byte, release, instance string) bool {
	if status != http.StatusOK {
		return false
	}
	var body map[string]any
	return json.Unmarshal(raw, &body) == nil && body["status"] == "ready" && body["version"] == release && body["instance_id"] == instance
}

// probeApplicationReady is the external acceptance probe for a freshly installed
// appliance. A JSON /readyz alone is not sufficient: in v0.1.4.14 the API answered
// /readyz correctly while the first request for the static GUI froze the whole
// process. The appliance is therefore accepted only if /readyz matches this
// deployment, the GUI page itself is served, and /readyz still answers afterwards.
//
// reachable reports whether the first request completed at the transport level;
// guiProblem is non-empty when /readyz matched but the GUI acceptance check failed.
func probeApplicationReady(ctx context.Context, client *http.Client, baseURL, release, instance string) (reachable, ready bool, guiProblem string) {
	status, _, raw, err := fetchForReadiness(ctx, client, baseURL+"/readyz", 1<<20)
	if err != nil && status == 0 {
		return false, false, ""
	}
	if err != nil || !readyzMatches(status, raw, release, instance) {
		return true, false, ""
	}
	status, contentType, page, err := fetchForReadiness(ctx, client, baseURL+"/", 4<<20)
	switch {
	case err != nil:
		return true, false, fmt.Sprintf("GET / failed: %v", err)
	case status != http.StatusOK:
		return true, false, fmt.Sprintf("GET / returned HTTP %d", status)
	case !strings.Contains(strings.ToLower(contentType), "text/html") || !strings.Contains(string(page), guiPageMarker):
		return true, false, "GET / did not return the Aruba Manager GUI page"
	}
	status, _, raw, err = fetchForReadiness(ctx, client, baseURL+"/readyz", 1<<20)
	if err != nil || !readyzMatches(status, raw, release, instance) {
		return true, false, "/readyz stopped answering after the GUI page was requested"
	}
	return true, true, ""
}

func tcpReachable(ctx context.Context, address string, timeout time.Duration) bool {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

type guestBootstrapStatus struct {
	Stage      string `json:"stage"`
	Message    string `json:"message"`
	Updated    string `json:"updated"`
	Line       int    `json:"line,omitempty"`
	Detail     string `json:"detail,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
}

type guestExecStart struct {
	PID int `json:"pid"`
}

type guestExecState struct {
	Exited   int    `json:"exited"`
	ExitCode int    `json:"exitcode"`
	OutData  string `json:"out-data"`
	ErrData  string `json:"err-data"`
}

func decodeGuestAgentText(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err == nil && len(decoded) > 0 && utf8.Valid(decoded) && !strings.ContainsRune(string(decoded), '\x00') {
		return strings.TrimSpace(string(decoded))
	}
	return trimmed
}

func validateBootstrapStatus(status *guestBootstrapStatus, instance string) error {
	if status == nil || strings.TrimSpace(status.Stage) == "" {
		return fmt.Errorf("bootstrap status did not include a stage")
	}
	if instance != "" && status.InstanceID != instance {
		return fmt.Errorf("bootstrap status is missing or has the wrong deployment instance")
	}
	return nil
}

func guestExec(ctx context.Context, client pveOperator, node string, vmid int, command ...string) (string, error) {
	if client == nil || node == "" || vmid == 0 || len(command) == 0 {
		return "", fmt.Errorf("guest agent is unavailable")
	}
	base := fmt.Sprintf("nodes/%s/qemu/%d/agent", url.PathEscape(node), vmid)
	// Proxmox exposes guest-ping as a POST command, not a GET query. Using GET
	// silently prevented all guest diagnostics in v0.1.4.9 even after QGA started.
	var ping map[string]any
	if err := client.post(ctx, base+"/ping", url.Values{}, &ping); err != nil {
		return "", err
	}
	values := url.Values{}
	for _, argument := range command {
		values.Add("command", argument)
	}
	var started guestExecStart
	if err := client.post(ctx, base+"/exec", values, &started); err != nil {
		return "", err
	}
	if started.PID <= 0 {
		return "", fmt.Errorf("guest agent returned an invalid process id")
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var state guestExecState
		path := base + "/exec-status?pid=" + strconv.Itoa(started.PID)
		if err := client.get(ctx, path, &state); err != nil {
			return "", err
		}
		if state.Exited == 1 {
			if state.ExitCode != 0 {
				return "", fmt.Errorf("guest command exited %d: %s", state.ExitCode, decodeGuestAgentText(state.ErrData))
			}
			return decodeGuestAgentText(state.OutData), nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("guest command did not complete before the diagnostic timeout")
}

func readGuestBootstrapStatus(ctx context.Context, client pveOperator, node string, vmid int, instance string) (*guestBootstrapStatus, error) {
	raw, err := guestExec(ctx, client, node, vmid, "/usr/bin/cat", "/var/lib/aruba-manager-installer/status.json")
	if err != nil {
		return nil, err
	}
	var status guestBootstrapStatus
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return nil, fmt.Errorf("parse guest bootstrap status: %w", err)
	}
	if err := validateBootstrapStatus(&status, instance); err != nil {
		return nil, err
	}
	return &status, nil
}

func readBootstrapStatusHTTP(ctx context.Context, client *http.Client, ip string, port int, token, instance string) (*guestBootstrapStatus, error) {
	if client == nil || port < 1 || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("temporary bootstrap status endpoint is unavailable")
	}
	statusURL := fmt.Sprintf("http://%s:%d/status/%s", ip, port, url.PathEscape(token))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, statusURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("temporary bootstrap status endpoint returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil {
		return nil, err
	}
	if len(raw) > 65536 {
		return nil, fmt.Errorf("temporary bootstrap status response is too large")
	}
	var status guestBootstrapStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return nil, fmt.Errorf("parse temporary bootstrap status: %w", err)
	}
	if err := validateBootstrapStatus(&status, instance); err != nil {
		return nil, err
	}
	return &status, nil
}

func readGuestBootstrapLog(ctx context.Context, client pveOperator, node string, vmid int) string {
	raw, err := guestExec(ctx, client, node, vmid, "/usr/bin/tail", "-n", "200", "/var/log/aruba-manager-bootstrap.log")
	if err != nil {
		return ""
	}
	if len(raw) > 14000 {
		raw = raw[len(raw)-14000:]
	}
	return strings.TrimSpace(raw)
}

func waitForApplicationDetailed(ctx context.Context, client pveOperator, node string, vmid int, ip string, port, statusPort int, statusToken, instance, release string, timeout time.Duration, notify func(level, message string)) error {
	deadline := time.Now().Add(timeout)
	readyTransport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
	}
	readyClient := &http.Client{Transport: readyTransport, Timeout: 8 * time.Second}
	statusTransport := &http.Transport{Proxy: nil}
	statusClient := &http.Client{Transport: statusTransport, Timeout: 4 * time.Second}
	defer readyTransport.CloseIdleConnections()
	defer statusTransport.CloseIdleConnections()

	baseURL := fmt.Sprintf("https://%s:%d", ip, port)
	readyURL := baseURL + "/readyz"
	lastGUIProblem := ""
	started := time.Now()
	lastMessage := ""
	lastStage := ""
	stageStarted := time.Time{}
	lastStatus := (*guestBootstrapStatus)(nil)
	lastStatusUpdated := ""
	lastStatusProgressAt := time.Time{}
	sshSeen := false
	httpsSeen := false
	statusObserved := false
	guestBootstrapComplete := false
	readySuccesses := 0
	nextAgentDiagnostic := time.Now()
	nextStatusPoll := time.Now()
	nextStageHeartbeat := time.Now()

	emit := func(level, message string) {
		if notify != nil && message != lastMessage {
			notify(level, message)
			lastMessage = message
		}
	}
	handleStatus := func(status *guestBootstrapStatus, source string) error {
		if status == nil {
			return nil
		}
		statusObserved = true
		lastStatus = status
		if strings.TrimSpace(status.Updated) != "" && status.Updated != lastStatusUpdated {
			lastStatusUpdated = status.Updated
			lastStatusProgressAt = time.Now()
		}
		guestBootstrapComplete = status.Stage == "complete"
		if status.Stage == "failed" {
			detail := strings.TrimSpace(status.Message)
			if status.Line > 0 {
				detail += fmt.Sprintf(" (bootstrap line %d)", status.Line)
			}
			if strings.TrimSpace(status.Detail) != "" {
				detail += "\nGuest bootstrap detail:\n" + strings.TrimSpace(status.Detail)
			} else if client != nil {
				if logTail := readGuestBootstrapLog(ctx, client, node, vmid); logTail != "" {
					detail += "\nGuest bootstrap log tail:\n" + logTail
				}
			}
			return fmt.Errorf("Aruba Manager first-boot installation failed: %s", detail)
		}
		if status.Stage != lastStage {
			lastStage = status.Stage
			stageStarted = time.Now()
			emit("info", fmt.Sprintf("First-boot stage (%s): %s", source, status.Message))
		}
		return nil
	}

	emit("info", "VM started with Standard VGA display; waiting for Ubuntu networking and cloud-init")
	for time.Now().Before(deadline) {
		if time.Now().After(nextStatusPoll) && statusPort > 0 && statusToken != "" {
			statusCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			status, statusErr := readBootstrapStatusHTTP(statusCtx, statusClient, ip, statusPort, statusToken, instance)
			cancel()
			nextStatusPoll = time.Now().Add(8 * time.Second)
			if statusErr == nil {
				if err := handleStatus(status, "direct guest status"); err != nil {
					return err
				}
			}
		}

		reachable, ready, guiProblem := probeApplicationReady(ctx, readyClient, baseURL, release, instance)
		if reachable {
			httpsSeen = true
		}
		if ready {
			readySuccesses++
			lastGUIProblem = ""
		} else {
			readySuccesses = 0
		}
		if guiProblem != "" {
			lastGUIProblem = guiProblem
			emit("warn", "Aruba Manager answers /readyz, but the web GUI acceptance check failed: "+guiProblem)
		}

		if !sshSeen && tcpReachable(ctx, net.JoinHostPort(ip, "22"), 1500*time.Millisecond) {
			sshSeen = true
			emit("success", "Ubuntu is online; waiting for the first-boot status service")
		}
		if !httpsSeen && tcpReachable(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), 1500*time.Millisecond) {
			httpsSeen = true
			emit("success", "Aruba Manager HTTPS is listening; waiting for database migration and readiness validation")
		}

		if client != nil && time.Now().After(nextAgentDiagnostic) {
			diagnosticCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			status, statusErr := readGuestBootstrapStatus(diagnosticCtx, client, node, vmid, instance)
			cancel()
			nextAgentDiagnostic = time.Now().Add(30 * time.Second)
			if statusErr == nil {
				if err := handleStatus(status, "QEMU guest agent"); err != nil {
					return err
				}
			}
		}

		if readySuccesses > 0 {
			if guestBootstrapComplete {
				emit("success", "Aruba Manager, host firewall, and first-boot hardening are complete")
				return nil
			}
			if statusObserved {
				emit("info", "Aruba Manager is online; final host firewall and first-boot cleanup are still running")
			} else if client == nil || readySuccesses >= 3 {
				emit("success", "Aruba Manager readiness remained stable across repeated external checks")
				return nil
			}
		}

		elapsed := time.Since(started)
		if statusObserved && !stageStarted.IsZero() && time.Now().After(nextStageHeartbeat) {
			stageMinutes := int(time.Since(stageStarted).Round(time.Minute) / time.Minute)
			if stageMinutes < 1 {
				stageMinutes = 1
			}
			emit("info", fmt.Sprintf("First-boot stage still active: %s (%d minute%s in this stage)", lastStatus.Message, stageMinutes, map[bool]string{true: "", false: "s"}[stageMinutes == 1]))
			nextStageHeartbeat = time.Now().Add(time.Minute)
		}
		if elapsed >= 2*time.Minute && !statusObserved {
			minutes := int(elapsed.Round(time.Minute) / time.Minute)
			if !sshSeen {
				emit("warn", fmt.Sprintf("VM is running but TCP/22 is not reachable after %d minutes; verify bridge, VLAN, static IP, gateway, and the Standard VGA console", minutes))
			} else if !httpsSeen {
				emit("warn", fmt.Sprintf("Ubuntu is reachable, but no trusted first-boot stage has been received after %d minutes; cloud-init may not have started the bootstrap script", minutes))
			} else {
				emit("info", fmt.Sprintf("Aruba Manager is responding on HTTPS; database initialization is still running (%d minutes elapsed)", minutes))
			}
		}
		if statusObserved && !lastStatusProgressAt.IsZero() && time.Since(lastStatusProgressAt) > 15*time.Minute {
			stage := lastStage
			if stage == "" {
				stage = "unknown"
			}
			detail := fmt.Sprintf("first-boot stage %q stopped publishing heartbeat updates for more than 15 minutes", stage)
			if client != nil {
				if logTail := readGuestBootstrapLog(ctx, client, node, vmid); logTail != "" {
					detail += "\nGuest bootstrap log tail:\n" + logTail
				}
			}
			return fmt.Errorf("%s", detail)
		}
		if elapsed >= 20*time.Minute && sshSeen && !statusObserved && !httpsSeen {
			return fmt.Errorf("Ubuntu is reachable, but the first-boot bootstrap did not publish any status within 20 minutes. Open the Standard VGA console and run 'sudo cloud-init status --long' and 'sudo tail -n 200 /var/log/cloud-init-output.log'. No application service has started")
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(readyPollInterval):
		}
	}

	logTail := ""
	if client != nil {
		logTail = readGuestBootstrapLog(ctx, client, node, vmid)
	}
	detail := fmt.Sprintf("timed out waiting for Aruba Manager first-boot installation at %s", readyURL)
	if lastGUIProblem != "" {
		// A matching /readyz proves the VM and API are up, so this is the most specific diagnosis.
		detail += "; /readyz answered, but the web GUI acceptance check did not pass (" + lastGUIProblem + "). The API process is running but is not serving its GUI correctly"
		if lastStatus != nil {
			detail += fmt.Sprintf(" (last reported first-boot stage: %q)", lastStatus.Stage)
		}
	} else if lastStatus != nil {
		detail += fmt.Sprintf("; last reported stage was %q: %s", lastStatus.Stage, lastStatus.Message)
	} else if !sshSeen {
		detail += "; the VM never became reachable on TCP/22, so verify the Proxmox bridge/VLAN and static network settings"
	} else if !httpsSeen {
		detail += "; Ubuntu was reachable, but no bootstrap status or Aruba Manager HTTPS service was observed"
	} else {
		detail += "; HTTPS started, but the readiness response did not match this deployment"
	}
	if logTail != "" {
		detail += "\nGuest bootstrap log tail:\n" + logTail
	}
	return fmt.Errorf("%s", detail)
}
