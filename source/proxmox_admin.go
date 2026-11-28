package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type AdminLoginRequest struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	OTPType           string `json:"otp_type,omitempty"`
	OTP               string `json:"otp,omitempty"`
}

type AdminLoginResponse struct {
	SessionID string         `json:"session_id"`
	Version   ProxmoxVersion `json:"version"`
	Nodes     []ProxmoxNode  `json:"nodes"`
	Username  string         `json:"username"`
	ExpiresAt string         `json:"expires_at"`
}

type AdminResourcesRequest struct {
	SessionID string `json:"session_id"`
	Node      string `json:"node"`
}

type PrepareProxmoxRequest struct {
	SessionID      string `json:"session_id"`
	Node           string `json:"node"`
	Pool           string `json:"pool"`
	StagingStorage string `json:"staging_storage"`
	StagingPath    string `json:"staging_path"`
	VMStorage      string `json:"vm_storage"`
	Bridge         string `json:"bridge"`
}

type PreparationStep struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type PrepareProxmoxResponse struct {
	PreparationID     string            `json:"preparation_id"`
	AuthorizationMode string            `json:"authorization_mode"`
	SessionExpiresAt  string            `json:"session_expires_at"`
	Node              string            `json:"node"`
	Pool              string            `json:"pool"`
	StagingStorage    string            `json:"staging_storage"`
	VMStorage         string            `json:"vm_storage"`
	Bridge            string            `json:"bridge"`
	CreatedPool       bool              `json:"created_pool"`
	CreatedStorage    bool              `json:"created_storage"`
	Steps             []PreparationStep `json:"steps"`
}

type adminSession struct {
	ID        string
	Username  string
	Client    *ticketClient
	CreatedAt time.Time
	ExpiresAt time.Time
}

type preparedEnvironment struct {
	ID               string
	AdminSessionID   string
	AdminUsername    string
	AdminClient      *ticketClient
	SessionExpiresAt time.Time
	Node             string
	Pool             string
	StagingStorage   string
	VMStorage        string
	Bridge           string
	CreatedPool      bool
	CreatedStorage   bool
	CreatedAt        time.Time
	Used             bool
	CleanupRunning   bool
	CleanupComplete  bool
	CleanupError     string
}

type ticketClient struct {
	base     string
	host     string
	port     int
	pin      string
	username string
	ticket   string
	csrf     string
	client   *http.Client
}

type ticketData struct {
	Ticket              string `json:"ticket"`
	CSRFPreventionToken string `json:"CSRFPreventionToken"`
	Username            string `json:"username"`
	NeedTFA             any    `json:"NeedTFA,omitempty"`
}

type storageConfig struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Path    string `json:"path,omitempty"`
	Content string `json:"content,omitempty"`
	Nodes   string `json:"nodes,omitempty"`
	Shared  int    `json:"shared,omitempty"`
}

func pinnedHTTPClient(host string, port int, fingerprint string) (*http.Client, string, error) {
	cleanHost, err := validateHost(host)
	if err != nil {
		return nil, "", err
	}
	if port == 0 {
		port = 8006
	}
	if port < 1 || port > 65535 {
		return nil, "", fmt.Errorf("Proxmox API port must be between 1 and 65535")
	}
	pin, err := normalizeFingerprint(fingerprint)
	if err != nil {
		return nil, "", fmt.Errorf("Proxmox certificate fingerprint: %w", err)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cleanHost, InsecureSkipVerify: true}
	tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("Proxmox did not present a TLS certificate")
		}
		cert := cs.PeerCertificates[0]
		sum := sha256.Sum256(cert.Raw)
		actual := hex.EncodeToString(sum[:])
		if actual != pin {
			return fmt.Errorf("Proxmox certificate fingerprint mismatch: expected %s, received %s", pin, actual)
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("Proxmox TLS certificate is outside its validity period")
		}
		return nil
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
	}
	base := fmt.Sprintf("https://%s:%d/api2/json", cleanHost, port)
	return &http.Client{Transport: transport}, base, nil
}

func loginTicket(ctx context.Context, req AdminLoginRequest) (*ticketClient, error) {
	if req.Port == 0 {
		req.Port = 8006
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || !strings.Contains(req.Username, "@") || strings.ContainsAny(req.Username, "\r\n") {
		return nil, fmt.Errorf("administrator username must include its realm, for example root@pam")
	}
	if req.Password == "" || strings.ContainsAny(req.Password, "\r\n") {
		return nil, fmt.Errorf("administrator password is required")
	}
	client, base, err := pinnedHTTPClient(req.Host, req.Port, req.CertificateSHA256)
	if err != nil {
		return nil, err
	}
	closeOnError := true
	defer func() {
		if closeOnError {
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	}()
	postTicket := func(values url.Values) (ticketData, error) {
		var out ticketData
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/access/ticket", strings.NewReader(values.Encode()))
		if err != nil {
			return out, err
		}
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		httpReq.Header.Set("Accept", "application/json")
		resp, err := client.Do(httpReq)
		if err != nil {
			return out, fmt.Errorf("Proxmox authentication request failed: %w", err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return out, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return out, fmt.Errorf("Proxmox rejected the administrator credentials (HTTP %d)", resp.StatusCode)
		}
		var env pveEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return out, fmt.Errorf("invalid Proxmox authentication response: %w", err)
		}
		if err := json.Unmarshal(env.Data, &out); err != nil {
			return out, fmt.Errorf("invalid Proxmox authentication data: %w", err)
		}
		return out, nil
	}

	first, err := postTicket(url.Values{"username": {req.Username}, "password": {req.Password}})
	if err != nil {
		return nil, err
	}
	needsTFA := first.NeedTFA != nil || strings.Contains(first.Ticket, "!tfa!")
	if needsTFA {
		otp := strings.TrimSpace(req.OTP)
		if otp == "" {
			return nil, fmt.Errorf("this administrator account requires a second factor; enter a TOTP code or recovery code")
		}
		otpType := strings.ToLower(strings.TrimSpace(req.OTPType))
		if otpType == "" {
			otpType = "totp"
		}
		if otpType != "totp" && otpType != "recovery" {
			return nil, fmt.Errorf("supported second-factor types are TOTP and recovery code")
		}
		second, err := postTicket(url.Values{
			"username":      {req.Username},
			"tfa-challenge": {first.Ticket},
			"password":      {otpType + ":" + otp},
		})
		if err != nil {
			return nil, err
		}
		first = second
	}
	if first.Ticket == "" || first.CSRFPreventionToken == "" {
		return nil, fmt.Errorf("Proxmox did not return a usable administrator session")
	}
	closeOnError = false
	pin, _ := normalizeFingerprint(req.CertificateSHA256)
	return &ticketClient{base: base, host: strings.TrimSpace(req.Host), port: req.Port, pin: pin, username: req.Username, ticket: first.Ticket, csrf: first.CSRFPreventionToken, client: client}, nil
}

func (c *ticketClient) close() {
	c.ticket = ""
	c.csrf = ""
	if c.client != nil {
		if tr, ok := c.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func (c *ticketClient) request(ctx context.Context, method, path string, values url.Values, out any) error {
	req, err := newProxmoxFormRequest(ctx, method, c.base+"/"+strings.TrimLeft(path, "/"), values)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cookie", "PVEAuthCookie="+c.ticket)
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("CSRFPreventionToken", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("Proxmox administrator API request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 1200 {
			msg = msg[:1200]
		}
		return fmt.Errorf("Proxmox administrator API returned HTTP %d: %s", resp.StatusCode, msg)
	}
	if out == nil {
		return nil
	}
	var env pveEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("invalid Proxmox API response: %w", err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("invalid Proxmox API data: %w", err)
	}
	return nil
}

func (c *ticketClient) get(ctx context.Context, path string, out any) error {
	return c.request(ctx, http.MethodGet, path, nil, out)
}
func (c *ticketClient) post(ctx context.Context, path string, values url.Values, out any) error {
	return c.request(ctx, http.MethodPost, path, values, out)
}
func (c *ticketClient) put(ctx context.Context, path string, values url.Values, out any) error {
	return c.request(ctx, http.MethodPut, path, values, out)
}
func (c *ticketClient) delete(ctx context.Context, path string, values url.Values, out any) error {
	return c.request(ctx, http.MethodDelete, path, values, out)
}

func normalizePrivilegeSet(value string) string {
	fields := strings.Fields(strings.ReplaceAll(value, ",", " "))
	// Small deterministic insertion sort keeps this file dependency-free.
	for i := 1; i < len(fields); i++ {
		for j := i; j > 0 && fields[j] < fields[j-1]; j-- {
			fields[j], fields[j-1] = fields[j-1], fields[j]
		}
	}
	return strings.Join(fields, " ")
}

func parseContentSet(value string) map[string]bool {
	result := map[string]bool{}
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			result[item] = true
		}
	}
	return result
}

func (a *App) storeAdminSession(session *adminSession) {
	a.mu.Lock()
	oldSession := a.adminSession
	oldPrepared := a.prepared
	running := a.install != nil && a.install.running
	a.mu.Unlock()
	if !running && oldPrepared != nil && !oldPrepared.CleanupComplete {
		_ = a.cleanupPrepared(context.Background(), oldPrepared)
	}
	a.mu.Lock()
	if oldSession != nil && oldSession.Client != nil && oldSession != session {
		oldSession.Client.close()
	}
	a.adminSession = session
	a.mu.Unlock()
}

func (a *App) releaseAdminSession(sessionID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.adminSession != nil && a.adminSession.ID == sessionID {
		if a.adminSession.Client != nil {
			a.adminSession.Client.close()
		}
		a.adminSession = nil
	}
}

func (a *App) getAdminSession(id string) (*adminSession, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.adminSession == nil || a.adminSession.ID != strings.TrimSpace(id) {
		return nil, fmt.Errorf("the Proxmox administrator session is missing; sign in again")
	}
	if time.Now().After(a.adminSession.ExpiresAt) {
		return nil, fmt.Errorf("the Proxmox administrator session expired; sign in again")
	}
	return a.adminSession, nil
}

func (a *App) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req AdminLoginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	client, err := loginTicket(ctx, req)
	// Remove credential material as early as possible.
	req.Password = ""
	req.OTP = ""
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, err)
		return
	}
	var versionInfo ProxmoxVersion
	if err := client.get(ctx, "version", &versionInfo); err != nil {
		client.close()
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	if !strings.HasPrefix(versionInfo.Version, "8.") && !strings.HasPrefix(versionInfo.Version, "9.") {
		client.close()
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("Proxmox VE %s is outside the reviewed 8.x/9.x range", versionInfo.Version))
		return
	}
	var nodes []ProxmoxNode
	if err := client.get(ctx, "nodes", &nodes); err != nil {
		client.close()
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	id, err := randomHex(18)
	if err != nil {
		client.close()
		writeAPIError(w, http.StatusInternalServerError, err)
		return
	}
	expires := time.Now().Add(105 * time.Minute)
	session := &adminSession{ID: id, Username: client.username, Client: client, CreatedAt: time.Now(), ExpiresAt: expires}
	a.storeAdminSession(session)
	writeJSON(w, http.StatusOK, AdminLoginResponse{SessionID: id, Version: versionInfo, Nodes: nodes, Username: client.username, ExpiresAt: expires.UTC().Format(time.RFC3339)})
}

func loadAdminResources(ctx context.Context, client *ticketClient, node string) (ProxmoxResourcesResponse, error) {
	node = strings.TrimSpace(node)
	if node == "" || strings.ContainsAny(node, "/\\?#") {
		return ProxmoxResourcesResponse{}, fmt.Errorf("a valid Proxmox node is required")
	}
	var result ProxmoxResourcesResponse
	if err := client.get(ctx, "version", &result.Version); err != nil {
		return result, err
	}
	if err := client.get(ctx, "nodes", &result.Nodes); err != nil {
		return result, err
	}
	if err := client.get(ctx, "nodes/"+url.PathEscape(node)+"/storage", &result.Storage); err != nil {
		return result, err
	}
	if err := client.get(ctx, "nodes/"+url.PathEscape(node)+"/network", &result.Network); err != nil {
		return result, err
	}
	_ = client.get(ctx, "pools", &result.Pools)
	var nextID any
	if err := client.get(ctx, "cluster/nextid", &nextID); err == nil {
		switch value := nextID.(type) {
		case string:
			result.NextID = value
		case float64:
			result.NextID = strconv.FormatInt(int64(value), 10)
		default:
			raw, _ := json.Marshal(value)
			result.NextID = strings.Trim(string(raw), "\"")
		}
	}
	return result, nil
}

func (a *App) handleAdminResources(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req AdminResourcesRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	session, err := a.getAdminSession(req.SessionID)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	result, err := loadAdminResources(ctx, session.Client, req.Node)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func ensurePool(ctx context.Context, client *ticketClient, pool string, steps *[]PreparationStep) (bool, error) {
	pool = strings.TrimSpace(pool)
	if pool == "" {
		*steps = append(*steps, PreparationStep{ID: "pool", Label: "Resource pool", Status: "complete", Detail: "No resource pool requested; the VM will be created without pool membership"})
		return false, nil
	}
	var pools []ProxmoxPool
	if err := client.get(ctx, "pools", &pools); err != nil {
		return false, fmt.Errorf("inspect resource pools: %w", err)
	}
	for _, existing := range pools {
		if existing.PoolID == pool {
			*steps = append(*steps, PreparationStep{ID: "pool", Label: "Aruba Manager resource pool", Status: "complete", Detail: "Reusing existing pool " + pool})
			return false, nil
		}
	}
	if err := client.post(ctx, "pools", form(map[string]string{"poolid": pool, "comment": "Aruba Manager virtual machines"}), nil); err != nil {
		return false, fmt.Errorf("create resource pool %s: %w. Use root@pam or an account with Pool.Allocate, or leave the pool field blank", pool, err)
	}
	*steps = append(*steps, PreparationStep{ID: "pool", Label: "Aruba Manager resource pool", Status: "complete", Detail: "Created pool " + pool})
	return true, nil
}

func ensureStagingStorage(ctx context.Context, client *ticketClient, node, storage, path string, steps *[]PreparationStep) (bool, error) {
	var configs []storageConfig
	if err := client.get(ctx, "storage", &configs); err != nil {
		return false, fmt.Errorf("inspect cluster storage configuration: %w", err)
	}
	for _, cfg := range configs {
		if cfg.Storage != storage {
			continue
		}
		content := parseContentSet(cfg.Content)
		if cfg.Type != "dir" || !content["import"] || !content["iso"] {
			return false, fmt.Errorf("existing storage %s must be a directory datastore that permits both import and iso content", storage)
		}
		if cfg.Nodes != "" {
			found := false
			for _, configuredNode := range strings.Split(cfg.Nodes, ",") {
				if strings.TrimSpace(configuredNode) == node {
					found = true
					break
				}
			}
			if !found {
				return false, fmt.Errorf("existing storage %s is not enabled on node %s", storage, node)
			}
		}
		detail := "Reusing existing storage " + storage
		if cfg.Path != "" {
			detail += " at " + cfg.Path
		}
		*steps = append(*steps, PreparationStep{ID: "storage", Label: "Temporary staging datastore", Status: "complete", Detail: detail})
		return false, nil
	}
	if path == "" || !strings.HasPrefix(path, "/") || path == "/" || path == "/var/lib/vz" || strings.Contains(path, "..") {
		return false, fmt.Errorf("staging datastore %s does not exist; provide a dedicated absolute directory path so the installer can create it", storage)
	}
	values := form(map[string]string{
		"storage":          storage,
		"type":             "dir",
		"path":             path,
		"content":          "import,iso",
		"nodes":            node,
		"shared":           "0",
		"create-base-path": "1",
		"create-subdirs":   "1",
	})
	if err := client.post(ctx, "storage", values, nil); err != nil {
		return false, fmt.Errorf("create dedicated staging storage %s: %w. Use root@pam or an account with Datastore.Allocate, or select an existing directory datastore that permits import and iso", storage, err)
	}
	*steps = append(*steps, PreparationStep{ID: "storage", Label: "Temporary staging datastore", Status: "complete", Detail: "Created " + storage + " at " + path})
	return true, nil
}

func (a *App) handlePrepareProxmox(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req PrepareProxmoxRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	session, err := a.getAdminSession(req.SessionID)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, err)
		return
	}
	req.Node = strings.TrimSpace(req.Node)
	req.Pool = strings.TrimSpace(req.Pool)
	req.StagingStorage = strings.TrimSpace(req.StagingStorage)
	req.StagingPath = strings.TrimSpace(req.StagingPath)
	req.VMStorage = strings.TrimSpace(req.VMStorage)
	req.Bridge = strings.TrimSpace(req.Bridge)
	for label, value := range map[string]string{"node": req.Node, "staging storage": req.StagingStorage, "VM storage": req.VMStorage, "bridge": req.Bridge} {
		if !pveNameRE.MatchString(value) {
			writeAPIError(w, http.StatusBadRequest, fmt.Errorf("invalid %s", label))
			return
		}
	}
	if req.Pool != "" && !pveNameRE.MatchString(req.Pool) {
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("invalid resource pool"))
		return
	}
	if req.StagingPath != "" && (!strings.HasPrefix(req.StagingPath, "/") || req.StagingPath == "/" || req.StagingPath == "/var/lib/vz" || strings.Contains(req.StagingPath, "..")) {
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("staging path must be a dedicated absolute path when a new datastore is required"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	resources, err := loadAdminResources(ctx, session.Client, req.Node)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	activeStorage := false
	for _, storage := range resources.Storage {
		if storage.Storage == req.VMStorage && storage.Active == 1 && storage.Enabled == 1 {
			activeStorage = true
			break
		}
	}
	if !activeStorage {
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("VM storage %s is not active on node %s", req.VMStorage, req.Node))
		return
	}
	bridgeFound := false
	for _, network := range resources.Network {
		if network.Iface == req.Bridge && (network.Type == "bridge" || strings.HasPrefix(network.Iface, "vmbr")) {
			bridgeFound = true
			break
		}
	}
	if !bridgeFound {
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("network bridge %s was not found on node %s", req.Bridge, req.Node))
		return
	}

	steps := []PreparationStep{
		{ID: "host", Label: "Ephemeral Proxmox authorization", Status: "complete", Detail: "Authenticated as " + session.Username + "; the ticket remains only in installer memory"},
		{ID: "roles", Label: "Cluster role changes", Status: "complete", Detail: "No custom roles, ACLs, users, or API tokens will be created"},
	}
	createdPool, err := ensurePool(ctx, session.Client, req.Pool, &steps)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err)
		return
	}
	createdStorage, err := ensureStagingStorage(ctx, session.Client, req.Node, req.StagingStorage, req.StagingPath, &steps)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, err)
		return
	}
	steps = append(steps, PreparationStep{ID: "permissions", Label: "Deployment authorization", Status: "complete", Detail: "The confirmed administrator session will be used directly and closed automatically after deployment"})

	prepID, err := randomHex(18)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err)
		return
	}
	prepared := &preparedEnvironment{
		ID: prepID, AdminSessionID: session.ID, AdminUsername: session.Username, AdminClient: session.Client,
		SessionExpiresAt: session.ExpiresAt, Node: req.Node, Pool: req.Pool, StagingStorage: req.StagingStorage,
		VMStorage: req.VMStorage, Bridge: req.Bridge, CreatedPool: createdPool, CreatedStorage: createdStorage,
		CreatedAt: time.Now(),
	}

	a.mu.Lock()
	old := a.prepared
	a.prepared = prepared
	if old != nil && old.AdminClient == prepared.AdminClient {
		old.CleanupComplete = true
	}
	a.mu.Unlock()
	if old != nil && old != prepared && old.AdminClient != prepared.AdminClient && !old.CleanupComplete {
		_ = a.cleanupPrepared(context.Background(), old)
	}

	writeJSON(w, http.StatusOK, PrepareProxmoxResponse{
		PreparationID: prepID, AuthorizationMode: "ephemeral_admin_session", SessionExpiresAt: session.ExpiresAt.UTC().Format(time.RFC3339),
		Node: req.Node, Pool: req.Pool, StagingStorage: req.StagingStorage, VMStorage: req.VMStorage, Bridge: req.Bridge,
		CreatedPool: createdPool, CreatedStorage: createdStorage, Steps: steps,
	})
}

func (a *App) cleanupPrepared(ctx context.Context, prep *preparedEnvironment) error {
	if prep == nil {
		return nil
	}
	a.mu.Lock()
	if prep.CleanupComplete {
		a.mu.Unlock()
		return nil
	}
	if prep.CleanupRunning {
		a.mu.Unlock()
		return fmt.Errorf("Proxmox session cleanup is already running")
	}
	prep.CleanupRunning = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		prep.CleanupRunning = false
		a.mu.Unlock()
	}()

	// v0.1.5.2-alpha.11 creates no temporary token or ACL objects. Cleanup therefore
	// consists of erasing the short-lived ticket/CSRF material and closing idle
	// TLS connections. This is intentionally idempotent.
	if prep.AdminClient != nil {
		prep.AdminClient.close()
	}
	a.mu.Lock()
	prep.CleanupComplete = true
	prep.CleanupError = ""
	a.mu.Unlock()
	return nil
}

func (a *App) handleRetryCleanup(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		PreparationID string `json:"preparation_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	a.mu.Lock()
	prep := a.prepared
	a.mu.Unlock()
	if prep == nil || prep.ID != strings.TrimSpace(req.PreparationID) {
		writeAPIError(w, http.StatusNotFound, fmt.Errorf("no matching prepared Proxmox environment exists"))
		return
	}
	if err := a.cleanupPrepared(r.Context(), prep); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	a.releaseAdminSession(prep.AdminSessionID)
	writeJSON(w, http.StatusOK, map[string]any{"cleaned": true, "message": "The ephemeral Proxmox administrator session was closed and erased from memory"})
}
