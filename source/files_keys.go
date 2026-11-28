package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

type browseRequest struct {
	Title       string `json:"title"`
	InitialPath string `json:"initial_path"`
	Filter      string `json:"filter"`
}

type generateKeyRequest struct {
	Path string `json:"path"`
}

func (a *App) handleBrowseFolder(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req browseRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	selected, err := selectFolder(req.Title, req.InitialPath)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": selected})
}

func (a *App) handleBrowseFile(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req browseRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	selected, err := selectFile(req.Title, req.InitialPath, req.Filter)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": selected})
}

func writeSSHString(buffer *bytes.Buffer, value []byte) {
	_ = binary.Write(buffer, binary.BigEndian, uint32(len(value)))
	_, _ = buffer.Write(value)
}

func generateECDSASSHKey(privatePath string) (string, string, error) {
	privatePath = filepath.Clean(privatePath)
	if strings.TrimSpace(privatePath) == "" {
		return "", "", fmt.Errorf("SSH private-key path is required")
	}
	publicPath := privatePath + ".pub"
	if _, err := os.Lstat(privatePath); err == nil {
		return "", "", fmt.Errorf("SSH private key already exists: %s", privatePath)
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("inspect SSH private-key path: %w", err)
	}
	if _, err := os.Lstat(publicPath); err == nil {
		return "", "", fmt.Errorf("SSH public key already exists: %s", publicPath)
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("inspect SSH public-key path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(privatePath), 0o700); err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	algorithm := []byte("ecdsa-sha2-nistp256")
	curve := []byte("nistp256")
	point := elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y)
	var blob bytes.Buffer
	writeSSHString(&blob, algorithm)
	writeSSHString(&blob, curve)
	writeSSHString(&blob, point)
	comment := "aruba-manager-installer"
	publicLine := string(algorithm) + " " + base64.StdEncoding.EncodeToString(blob.Bytes()) + " " + comment + "\n"

	directory := filepath.Dir(privatePath)
	privateFile, err := os.CreateTemp(directory, "."+filepath.Base(privatePath)+".tmp-*")
	if err != nil {
		return "", "", err
	}
	tempPrivate := privateFile.Name()
	cleanupPrivate := true
	defer func() {
		if cleanupPrivate {
			_ = os.Remove(tempPrivate)
		}
	}()
	if err := privateFile.Chmod(0o600); err != nil {
		privateFile.Close()
		return "", "", err
	}
	if _, err := privateFile.Write(privatePEM); err != nil {
		privateFile.Close()
		return "", "", err
	}
	if err := privateFile.Sync(); err != nil {
		privateFile.Close()
		return "", "", err
	}
	if err := privateFile.Close(); err != nil {
		return "", "", err
	}

	publicFile, err := os.CreateTemp(directory, "."+filepath.Base(publicPath)+".tmp-*")
	if err != nil {
		return "", "", err
	}
	tempPublic := publicFile.Name()
	cleanupPublic := true
	defer func() {
		if cleanupPublic {
			_ = os.Remove(tempPublic)
		}
	}()
	if err := publicFile.Chmod(0o644); err != nil {
		publicFile.Close()
		return "", "", err
	}
	if _, err := publicFile.Write([]byte(publicLine)); err != nil {
		publicFile.Close()
		return "", "", err
	}
	if err := publicFile.Sync(); err != nil {
		publicFile.Close()
		return "", "", err
	}
	if err := publicFile.Close(); err != nil {
		return "", "", err
	}

	// Hard-link publication is atomic and fails rather than replacing an existing
	// key. Both temporary files are created in the target directory, so this does
	// not cross filesystems.
	if err := os.Link(tempPrivate, privatePath); err != nil {
		return "", "", fmt.Errorf("publish SSH private key without replacing an existing file: %w", err)
	}
	if err := os.Link(tempPublic, publicPath); err != nil {
		_ = os.Remove(privatePath)
		return "", "", fmt.Errorf("publish SSH public key without replacing an existing file: %w", err)
	}
	_ = os.Remove(tempPrivate)
	cleanupPrivate = false
	_ = os.Remove(tempPublic)
	cleanupPublic = false

	if err := restrictPrivateKeyACL(privatePath); err != nil {
		_ = os.Remove(privatePath)
		_ = os.Remove(publicPath)
		return "", "", err
	}
	return privatePath, publicPath, nil
}

func restrictPrivateKeyACL(path string) error {
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("restrict SSH private-key permissions: %w", err)
		}
		return nil
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("determine current Windows user for SSH key ACL: %w", err)
	}
	principal := strings.TrimSpace(current.Uid)
	if principal != "" {
		principal = "*" + principal
	} else {
		principal = strings.TrimSpace(current.Username)
	}
	if principal == "" {
		return fmt.Errorf("current Windows account has no SID or username for SSH key ACL")
	}
	output, err := exec.Command("icacls.exe", path, "/inheritance:r", "/grant:r", principal+":(F)").CombinedOutput()
	if err != nil {
		return fmt.Errorf("restrict SSH private-key ACL with icacls: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func defaultSSHKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("USERPROFILE")
	}
	return filepath.Join(home, ".ssh", "aruba_manager_installer_ecdsa")
}

func (a *App) handleGenerateSSHKey(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req generateKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		req.Path = defaultSSHKeyPath()
	}
	privatePath, publicPath, err := generateECDSASSHKey(req.Path)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"private_key_path": privatePath,
		"public_key_path":  publicPath,
		"message":          "SSH key created. Keep the private key secure; only the public key is sent to Proxmox.",
	})
}
