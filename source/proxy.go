package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Outbound proxy and corporate trust support for networks that only reach the
// internet through an (often TLS-intercepting) HTTP proxy. The settings apply
// to the guest's package manager, curl, the Docker daemon, and image builds
// only; they are deliberately never injected into the running application
// containers, whose AP-management traffic must not traverse a proxy.

const (
	maxNoProxyEntries  = 32
	maxCABundleBytes   = 1 << 20
	maxCABundleCerts   = 500
	maxProxyURLLength  = 255
	maxNoProxyEntryLen = 253
)

var noProxyHostRE = regexp.MustCompile(`^(\*\.|\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// normalizeProxyURL validates an http(s)://host[:port] proxy URL. Credentials
// are rejected: they would be written to several world-readable locations in
// the guest (apt configuration, systemd drop-ins, process environments).
func normalizeProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > maxProxyURLLength {
		return "", fmt.Errorf("proxy URL is too long")
	}
	if strings.ContainsAny(raw, " \t\r\n'\"`\\$;|&<>") {
		return "", fmt.Errorf("proxy URL contains unsupported characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid proxy URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("proxy URL must start with http:// or https://")
	}
	if u.User != nil {
		return "", fmt.Errorf("proxy URL must not contain credentials; use an IP-allowlisted or Kerberos-free proxy endpoint")
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", fmt.Errorf("proxy URL must be scheme://host[:port] with no path, query, or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("proxy URL is missing a host")
	}
	if ip := net.ParseIP(host); ip == nil {
		if err := validateDNSName(host, false); err != nil {
			return "", fmt.Errorf("invalid proxy host: %w", err)
		}
	} else if ip.To4() == nil {
		return "", fmt.Errorf("proxy host must be a DNS name or IPv4 address")
	}
	out := scheme + "://" + host
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("proxy port must be between 1 and 65535")
		}
		out += ":" + strconv.Itoa(n)
	}
	return out, nil
}

// normalizeNoProxy validates operator-supplied bypass entries: host names,
// .domain or *.domain suffixes, IPv4 addresses, or IPv4 CIDRs.
func normalizeNoProxy(entries []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range entries {
		value := strings.ToLower(strings.TrimSpace(raw))
		if value == "" {
			continue
		}
		if len(value) > maxNoProxyEntryLen {
			return nil, fmt.Errorf("proxy bypass entry %q is too long", raw)
		}
		switch {
		case strings.Contains(value, "/"):
			ip, network, err := net.ParseCIDR(value)
			if err != nil || ip.To4() == nil {
				return nil, fmt.Errorf("proxy bypass entry %q is not a valid IPv4 CIDR", raw)
			}
			value = network.String()
		case net.ParseIP(value) != nil:
			ip := net.ParseIP(value)
			if ip.To4() == nil {
				return nil, fmt.Errorf("proxy bypass entry %q must be IPv4", raw)
			}
			value = ip.To4().String()
		default:
			if !noProxyHostRE.MatchString(value) {
				return nil, fmt.Errorf("proxy bypass entry %q must be a host name, .domain suffix, IPv4 address, or IPv4 CIDR", raw)
			}
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	if len(out) > maxNoProxyEntries {
		return nil, fmt.Errorf("provide at most %d proxy bypass entries", maxNoProxyEntries)
	}
	return out, nil
}

// guestNoProxy returns the bypass list written to the guest: loopback, the
// appliance's own address and name (readiness checks), then operator entries.
func guestNoProxy(appIP, appHostname string, extra []string) []string {
	base := []string{"localhost", "127.0.0.1", "::1", appIP, appHostname}
	var out []string
	seen := map[string]bool{}
	for _, value := range append(base, extra...) {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

// loadCABundle reads a PEM file of CA certificates (for example, the root and
// issuing CAs of a TLS-intercepting proxy) and returns a normalized PEM bundle
// containing only the parsed certificates.
func loadCABundle(path string) (string, int, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", 0, nil
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, fmt.Errorf("corporate CA file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("corporate CA file must be a regular file")
	}
	if info.Size() == 0 || info.Size() > maxCABundleBytes {
		return "", 0, fmt.Errorf("corporate CA file must be between 1 byte and 1 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("corporate CA file: %w", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxCABundleBytes+1))
	if err != nil {
		return "", 0, fmt.Errorf("corporate CA file: %w", err)
	}
	return normalizeCABundle(raw)
}

func normalizeCABundle(raw []byte) (string, int, error) {
	var out strings.Builder
	count := 0
	seen := map[string]bool{}
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return "", 0, fmt.Errorf("corporate CA file contains a %q block; only CERTIFICATE blocks are allowed", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", 0, fmt.Errorf("corporate CA file contains an unparsable certificate: %w", err)
		}
		// Version 1 roots carry no basic constraints; anything that declares
		// them must be a CA. This rejects server (leaf) certificates selected
		// by mistake, which would not establish trust and could mislead.
		if cert.BasicConstraintsValid && !cert.IsCA {
			return "", 0, fmt.Errorf("corporate CA file contains a non-CA certificate (%s); export the root/issuing CA instead", cert.Subject.String())
		}
		key := string(block.Bytes)
		if seen[key] {
			continue
		}
		seen[key] = true
		count++
		if count > maxCABundleCerts {
			return "", 0, fmt.Errorf("corporate CA file contains more than %d certificates", maxCABundleCerts)
		}
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}); err != nil {
			return "", 0, err
		}
	}
	if count == 0 {
		return "", 0, fmt.Errorf("corporate CA file contains no PEM certificates (export it as Base-64 encoded X.509)")
	}
	return out.String(), count, nil
}
