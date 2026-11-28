package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func sha256Path(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.CopyBuffer(h, f, make([]byte, 1<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyUbuntuImage(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("Ubuntu image is not a regular file")
	}
	got, err := sha256Path(path)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(got, ubuntuImageSHA256) {
		return "", fmt.Errorf("Ubuntu image checksum mismatch: expected %s, received %s", ubuntuImageSHA256, got)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	magic := make([]byte, 4)
	if _, err := io.ReadFull(file, magic); err != nil {
		return "", err
	}
	if !(magic[0] == 0x51 && magic[1] == 0x46 && magic[2] == 0x49 && magic[3] == 0xfb) {
		return "", fmt.Errorf("Ubuntu image is not QCOW2")
	}
	return strings.ToLower(got), nil
}

func (a *App) locateBundledUbuntuImage() (string, error) {
	explicit := strings.TrimSpace(os.Getenv("ARUBA_MANAGER_UBUNTU_IMAGE"))
	var candidate string
	if explicit != "" {
		candidate = explicit
	} else {
		candidate = filepath.Join(filepath.Dir(a.appSourceDir), "prebuilt", ubuntuImageName)
	}
	_, err := os.Lstat(candidate)
	if err != nil {
		if os.IsNotExist(err) && explicit == "" {
			return "", nil
		}
		return "", fmt.Errorf("bundled Ubuntu image %s: %w", candidate, err)
	}
	if _, err := verifyUbuntuImage(candidate); err != nil {
		return "", fmt.Errorf("bundled Ubuntu image %s: %w", candidate, err)
	}
	return candidate, nil
}

func (a *App) downloadUbuntuImage(ctx context.Context) (string, error) {
	bundled, err := a.locateBundledUbuntuImage()
	if err != nil {
		return "", err
	}
	if bundled != "" {
		a.publish(Event{Type: "status", Phase: "download", Level: "success", Message: "Using packaged and checksum-verified Ubuntu 24.04 image", Percent: 100})
		return bundled, nil
	}

	final := filepath.Join(a.cacheDir, "ubuntu-24.04-"+ubuntuReleaseSerial+"-amd64.qcow2")
	if info, statErr := os.Lstat(final); statErr == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("cached Ubuntu image path is not a regular file: %s", final)
		}
		a.publish(Event{Type: "status", Phase: "download", Level: "info", Message: "Checking cached Ubuntu image"})
		if _, verifyErr := verifyUbuntuImage(final); verifyErr == nil {
			a.publish(Event{Type: "status", Phase: "download", Level: "success", Message: "Verified cached Ubuntu 24.04 image", Percent: 100})
			return final, nil
		}
		if err := os.Remove(final); err != nil {
			return "", fmt.Errorf("remove invalid cached Ubuntu image: %w", err)
		}
	} else if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("inspect cached Ubuntu image: %w", statErr)
	}

	part := final + ".part"
	var start int64
	if info, statErr := os.Lstat(part); statErr == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("partial Ubuntu image path is not a regular file: %s", part)
		}
		start = info.Size()
		if start > 4<<30 {
			if err := os.Remove(part); err != nil {
				return "", fmt.Errorf("remove oversized partial Ubuntu image: %w", err)
			}
			start = 0
		}
	} else if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("inspect partial Ubuntu image: %w", statErr)
	}
	downloadCtx, cancelDownload := context.WithTimeout(ctx, 2*time.Hour)
	defer cancelDownload()
	req, err := http.NewRequestWithContext(downloadCtx, http.MethodGet, ubuntuImageURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept-Encoding", "identity")
	if start > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   0,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			target, err := url.Parse(request.URL.String())
			if err != nil || target.Scheme != "https" {
				return fmt.Errorf("Canonical image redirect must remain HTTPS")
			}
			return nil
		},
	}
	defer transport.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download Ubuntu image: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && start > 0 {
		// A stale or overlong partial file can otherwise make every future
		// installation fail at the same resume request. Reset it once and restart.
		if err := os.Remove(part); err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("reset rejected partial Ubuntu image: %w", err)
		}
		return a.downloadUbuntuImage(ctx)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return "", fmt.Errorf("Canonical image download returned HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusPartialContent {
		expectedPrefix := fmt.Sprintf("bytes %d-", start)
		if !strings.HasPrefix(resp.Header.Get("Content-Range"), expectedPrefix) {
			_ = os.Remove(part)
			return "", fmt.Errorf("Canonical image server returned an unexpected Content-Range")
		}
	}
	if start > 0 && resp.StatusCode == http.StatusOK {
		start = 0
		_ = os.Remove(part)
	}
	if resp.ContentLength > 0 && start+resp.ContentLength > 4<<30 {
		return "", fmt.Errorf("Canonical image download exceeds the 4 GiB safety limit")
	}
	var flags int
	if start > 0 {
		if info, statErr := os.Lstat(part); statErr != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("partial Ubuntu image changed while resuming")
		}
		flags = os.O_WRONLY | os.O_APPEND
	} else {
		if err := os.Remove(part); err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("reset partial Ubuntu image: %w", err)
		}
		flags = os.O_CREATE | os.O_EXCL | os.O_WRONLY
	}
	out, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return "", err
	}
	total := resp.ContentLength
	if total > 0 {
		total += start
	}
	current := start
	buf := make([]byte, 1<<20)
	last := time.Now()
	idleTimedOut := make(chan struct{})
	idleReset := make(chan struct{}, 1)
	idleDone := make(chan struct{})
	go func() {
		timer := time.NewTimer(3 * time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				close(idleTimedOut)
				cancelDownload()
				return
			case <-idleReset:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(3 * time.Minute)
			case <-idleDone:
				return
			}
		}
	}()
	defer close(idleDone)

	a.publish(Event{Type: "status", Phase: "download", Level: "info", Message: "Downloading pinned Ubuntu 24.04 LTS cloud image", Current: current, Total: total})
	for {
		n, re := resp.Body.Read(buf)
		if n > 0 {
			select {
			case idleReset <- struct{}{}:
			default:
			}
			if _, err = out.Write(buf[:n]); err != nil {
				out.Close()
				return "", err
			}
			current += int64(n)
			if current > 4<<30 {
				out.Close()
				_ = os.Remove(part)
				return "", fmt.Errorf("Canonical image download exceeded the 4 GiB safety limit")
			}
			if time.Since(last) > 500*time.Millisecond {
				pct := float64(0)
				if total > 0 {
					pct = float64(current) * 100 / float64(total)
				}
				a.publish(Event{Type: "progress", Phase: "download", Level: "info", Message: "Downloading Ubuntu cloud image", Current: current, Total: total, Percent: pct})
				last = time.Now()
			}
		}
		if re == io.EOF {
			break
		}
		if re != nil {
			out.Close()
			select {
			case <-idleTimedOut:
				return "", fmt.Errorf("Canonical image download stalled for more than 3 minutes")
			default:
			}
			if errors.Is(downloadCtx.Err(), context.DeadlineExceeded) {
				return "", fmt.Errorf("Canonical image download exceeded the 2-hour safety timeout")
			}
			return "", re
		}
		select {
		case <-ctx.Done():
			out.Close()
			return "", ctx.Err()
		default:
		}
	}
	if err = out.Sync(); err != nil {
		out.Close()
		return "", err
	}
	if err = out.Close(); err != nil {
		return "", err
	}
	a.publish(Event{Type: "status", Phase: "verify", Level: "info", Message: "Verifying Canonical image SHA-256"})
	got, verifyErr := verifyUbuntuImage(part)
	if verifyErr != nil {
		_ = os.Remove(part)
		return "", verifyErr
	}
	if _, statErr := os.Lstat(final); statErr == nil {
		return "", fmt.Errorf("refusing to replace an existing Ubuntu image cache entry")
	} else if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("inspect Ubuntu image cache destination: %w", statErr)
	}
	if err = os.Rename(part, final); err != nil {
		return "", err
	}
	a.publish(Event{Type: "status", Phase: "verify", Level: "success", Message: "Ubuntu image verified against Canonical release checksum", Percent: 100, Data: map[string]string{"sha256": got, "serial": ubuntuReleaseSerial, "size": strconv.FormatInt(current, 10)}})
	return final, nil
}
