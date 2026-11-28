package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type CertificateProbeRequest struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type CertificateProbeResponse struct {
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	Subject           string   `json:"subject"`
	CommonName        string   `json:"common_name"`
	Issuer            string   `json:"issuer"`
	NotBefore         string   `json:"not_before"`
	NotAfter          string   `json:"not_after"`
	DNSNames          []string `json:"dns_names"`
	IPAddresses       []string `json:"ip_addresses"`
	SystemTrusted     bool     `json:"system_trusted"`
	TrustError        string   `json:"trust_error,omitempty"`
	Expired           bool     `json:"expired"`
}

type ProxmoxAuth struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	CertificateSHA256 string `json:"certificate_sha256"`
	TokenID           string `json:"token_id"`
	TokenSecret       string `json:"token_secret"`
}

type ProxmoxVersion struct {
	Version string `json:"version"`
	Release string `json:"release"`
	RepoID  string `json:"repoid"`
}

type ProxmoxNode struct {
	Node   string  `json:"node"`
	Status string  `json:"status"`
	CPU    float64 `json:"cpu,omitempty"`
	MaxCPU int     `json:"maxcpu,omitempty"`
	Memory int64   `json:"mem,omitempty"`
	MaxMem int64   `json:"maxmem,omitempty"`
}

type ProxmoxStorage struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Active  int    `json:"active"`
	Enabled int    `json:"enabled"`
	Shared  int    `json:"shared"`
	Avail   int64  `json:"avail,omitempty"`
	Total   int64  `json:"total,omitempty"`
}

type ProxmoxNetwork struct {
	Iface  string `json:"iface"`
	Type   string `json:"type"`
	Active int    `json:"active"`
	CIDR   string `json:"cidr,omitempty"`
	Bridge string `json:"bridge_ports,omitempty"`
}

type ProxmoxPool struct {
	PoolID  string `json:"poolid"`
	Comment string `json:"comment,omitempty"`
}

type ProxmoxTestRequest struct {
	ProxmoxAuth
}

type ProxmoxResourcesRequest struct {
	ProxmoxAuth
	Node string `json:"node"`
}

type ProxmoxResourcesResponse struct {
	Version ProxmoxVersion   `json:"version"`
	Nodes   []ProxmoxNode    `json:"nodes"`
	Storage []ProxmoxStorage `json:"storage"`
	Network []ProxmoxNetwork `json:"network"`
	Pools   []ProxmoxPool    `json:"pools"`
	NextID  string           `json:"next_id"`
}

type pveEnvelope struct {
	Data json.RawMessage `json:"data"`
}

type proxmoxClient struct {
	base        string
	tokenID     string
	tokenSecret string
	client      *http.Client
}

func validateHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("Proxmox hostname or IP is required")
	}
	if strings.ContainsAny(host, "/\\?#@") || strings.Contains(host, "..") {
		return "", fmt.Errorf("invalid Proxmox hostname or IP")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil && ip.To16() == nil {
			return "", fmt.Errorf("invalid Proxmox IP address")
		}
		return host, nil
	}
	if len(host) > 253 {
		return "", fmt.Errorf("Proxmox hostname is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid Proxmox hostname")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' {
				return "", fmt.Errorf("invalid Proxmox hostname")
			}
		}
	}
	return host, nil
}

func probeCertificate(ctx context.Context, host string, port int) (CertificateProbeResponse, error) {
	var result CertificateProbeResponse
	cleanHost, err := validateHost(host)
	if err != nil {
		return result, err
	}
	if port < 1 || port > 65535 {
		return result, fmt.Errorf("Proxmox API port must be between 1 and 65535")
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	if net.ParseIP(cleanHost) == nil {
		tlsConfig.ServerName = cleanHost
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(cleanHost, strconv.Itoa(port)), tlsConfig)
	if err != nil {
		return result, fmt.Errorf("TLS connection failed: %w", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if len(state.PeerCertificates) == 0 {
		return result, fmt.Errorf("Proxmox did not present a certificate")
	}
	cert := state.PeerCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	result.FingerprintSHA256 = hex.EncodeToString(sum[:])
	result.Subject = cert.Subject.String()
	result.CommonName = cert.Subject.CommonName
	result.Issuer = cert.Issuer.String()
	result.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	result.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	result.DNSNames = append([]string(nil), cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		result.IPAddresses = append(result.IPAddresses, ip.String())
	}
	now := time.Now()
	result.Expired = now.Before(cert.NotBefore) || now.After(cert.NotAfter)

	roots, _ := x509.SystemCertPool()
	if roots != nil {
		opts := x509.VerifyOptions{Roots: roots, DNSName: cleanHost, Intermediates: x509.NewCertPool()}
		for _, intermediate := range state.PeerCertificates[1:] {
			opts.Intermediates.AddCert(intermediate)
		}
		if _, verifyErr := cert.Verify(opts); verifyErr == nil {
			result.SystemTrusted = true
		} else {
			result.TrustError = verifyErr.Error()
		}
	}
	return result, nil
}

func newProxmoxClient(auth ProxmoxAuth) (*proxmoxClient, error) {
	host, err := validateHost(auth.Host)
	if err != nil {
		return nil, err
	}
	if auth.Port == 0 {
		auth.Port = 8006
	}
	if auth.Port < 1 || auth.Port > 65535 {
		return nil, fmt.Errorf("Proxmox API port must be between 1 and 65535")
	}
	if !strings.Contains(auth.TokenID, "@") || !strings.Contains(auth.TokenID, "!") || strings.ContainsAny(auth.TokenID, "\r\n") {
		return nil, fmt.Errorf("temporary token ID must have the form user@realm!token")
	}
	if strings.TrimSpace(auth.TokenSecret) == "" || strings.ContainsAny(auth.TokenSecret, "\r\n") {
		return nil, fmt.Errorf("temporary token secret is required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if pin := strings.TrimSpace(auth.CertificateSHA256); pin != "" {
		normalized, err := normalizeFingerprint(pin)
		if err != nil {
			return nil, err
		}
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("Proxmox did not present a TLS certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			actual := hex.EncodeToString(sum[:])
			if actual != normalized {
				return fmt.Errorf("Proxmox certificate fingerprint mismatch: expected %s, received %s", normalized, actual)
			}
			now := time.Now()
			cert := cs.PeerCertificates[0]
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return fmt.Errorf("Proxmox TLS certificate is outside its validity period")
			}
			return nil
		}
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &proxmoxClient{
		base:        fmt.Sprintf("https://%s:%d/api2/json", host, auth.Port),
		tokenID:     auth.TokenID,
		tokenSecret: auth.TokenSecret,
		client:      &http.Client{Transport: transport},
	}, nil
}

func (c *proxmoxClient) close() {
	if transport, ok := c.client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
	c.tokenSecret = ""
}

func (c *proxmoxClient) get(ctx context.Context, path string, out interface{}) error {
	requestURL := c.base + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.tokenID+"="+c.tokenSecret)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("Proxmox API request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message := strings.TrimSpace(string(body))
		if len(message) > 800 {
			message = message[:800]
		}
		return fmt.Errorf("Proxmox API returned HTTP %d: %s", resp.StatusCode, message)
	}
	var envelope pveEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("invalid Proxmox API response: %w", err)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("invalid Proxmox API data: %w", err)
	}
	return nil
}

func (a *App) handleProbeCertificate(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req CertificateProbeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	if req.Port == 0 {
		req.Port = 8006
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	result, err := probeCertificate(ctx, req.Host, req.Port)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *App) handleTestProxmox(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req ProxmoxTestRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	client, err := newProxmoxClient(req.ProxmoxAuth)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	defer client.close()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var versionInfo ProxmoxVersion
	if err := client.get(ctx, "version", &versionInfo); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	var nodes []ProxmoxNode
	if err := client.get(ctx, "nodes", &nodes); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	for i := range nodes {
		nodes[i].Node = strings.TrimSpace(nodes[i].Node)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"connected": true,
		"version":   versionInfo,
		"nodes":     nodes,
	})
}

func (a *App) handleProxmoxResources(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req ProxmoxResourcesRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	req.Node = strings.TrimSpace(req.Node)
	if req.Node == "" || strings.ContainsAny(req.Node, "/\\?#") {
		writeAPIError(w, http.StatusBadRequest, fmt.Errorf("a valid Proxmox node is required"))
		return
	}
	client, err := newProxmoxClient(req.ProxmoxAuth)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	defer client.close()
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	var result ProxmoxResourcesResponse
	if err := client.get(ctx, "version", &result.Version); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	if err := client.get(ctx, "nodes", &result.Nodes); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	if err := client.get(ctx, "nodes/"+url.PathEscape(req.Node)+"/storage", &result.Storage); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	if err := client.get(ctx, "nodes/"+url.PathEscape(req.Node)+"/network", &result.Network); err != nil {
		writeAPIError(w, http.StatusBadGateway, err)
		return
	}
	if err := client.get(ctx, "pools", &result.Pools); err != nil {
		// Pools are convenient but not essential for the rest of discovery.
		result.Pools = []ProxmoxPool{}
	}
	var nextID interface{}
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
	writeJSON(w, http.StatusOK, result)
}
