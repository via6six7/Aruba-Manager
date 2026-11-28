package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type prebuiltImageBundle struct {
	Path   string
	SHA256 string
	Size   int64
}

const maxPrebuiltImageBundleSize int64 = 2 << 30 // 2 GiB, below ISO-9660's per-file limit.

func readBundleDigest(path, archiveName string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(raw))
	if (len(fields) != 1 && len(fields) != 2) || len(fields[0]) != 64 {
		return "", fmt.Errorf("invalid SHA-256 sidecar; expected '<digest>' or '<digest>  <archive>'")
	}
	digest := strings.ToLower(fields[0])
	if _, err := hex.DecodeString(digest); err != nil {
		return "", fmt.Errorf("invalid archive SHA-256")
	}
	if len(fields) > 1 {
		recorded := strings.TrimPrefix(fields[1], "*")
		recorded = strings.TrimPrefix(recorded, "./")
		if filepath.Base(recorded) != archiveName {
			return "", fmt.Errorf("SHA-256 sidecar names %q instead of %q", recorded, archiveName)
		}
	}
	return digest, nil
}

func verifyPrebuiltImageBundle(path string) (*prebuiltImageBundle, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("prebuilt image archive is not a regular file")
	}
	if info.Size() < 1024 || info.Size() > maxPrebuiltImageBundleSize {
		return nil, fmt.Errorf("prebuilt image archive size %d is outside the 1 KiB to 2 GiB safety range", info.Size())
	}
	expected, err := readBundleDigest(path+".sha256", filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("verify prebuilt image digest metadata: %w", err)
	}
	actual, err := sha256Path(path)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(actual, expected) {
		return nil, fmt.Errorf("prebuilt image archive checksum mismatch")
	}
	return &prebuiltImageBundle{Path: path, SHA256: strings.ToLower(actual), Size: info.Size()}, nil
}

// locatePrebuiltImageBundle returns nil when the package intentionally contains
// no image bundle. If an explicit or packaged bundle exists, any validation
// problem is fatal: silently falling back to a network build could mask package
// tampering or an incomplete release.
func locatePrebuiltImageBundle(appSourceDir string) (*prebuiltImageBundle, error) {
	var candidates []string
	explicit := strings.TrimSpace(os.Getenv("ARUBA_MANAGER_IMAGE_BUNDLE"))
	if explicit != "" {
		candidates = append(candidates, explicit)
	}
	packageRoot := filepath.Dir(filepath.Clean(appSourceDir))
	candidates = append(candidates,
		filepath.Join(packageRoot, "prebuilt", "aruba-manager-images-amd64.tar.gz"),
	)
	seen := map[string]bool{}
	for index, candidate := range candidates {
		candidate = filepath.Clean(candidate)
		if seen[candidate] {
			continue
		}
		seen[candidate] = true
		_, err := os.Lstat(candidate)
		if err != nil {
			if os.IsNotExist(err) && index > 0 && explicit == "" {
				continue
			}
			if os.IsNotExist(err) && explicit == "" {
				continue
			}
			return nil, fmt.Errorf("prebuilt image archive %s: %w", candidate, err)
		}
		bundle, err := verifyPrebuiltImageBundle(candidate)
		if err != nil {
			return nil, fmt.Errorf("prebuilt image archive %s: %w", candidate, err)
		}
		return bundle, nil
	}
	if explicit != "" {
		return nil, fmt.Errorf("ARUBA_MANAGER_IMAGE_BUNDLE did not identify a usable archive")
	}
	return nil, nil
}

type prebuiltAppArchive struct {
	Path   string
	SHA256 string
	Size   int64
}

func verifyPrebuiltAppArchive(path string) (*prebuiltAppArchive, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("prebuilt application archive is not a regular file")
	}
	if info.Size() < 1024 || info.Size() > 256<<20 {
		return nil, fmt.Errorf("prebuilt application archive size is outside the 1 KiB to 256 MiB safety range")
	}
	expected, err := readBundleDigest(path+".sha256", filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("verify prebuilt application archive digest metadata: %w", err)
	}
	actual, err := sha256Path(path)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(actual, expected) {
		return nil, fmt.Errorf("prebuilt application archive checksum mismatch")
	}
	return &prebuiltAppArchive{Path: path, SHA256: strings.ToLower(actual), Size: info.Size()}, nil
}

func locatePrebuiltAppArchive(appSourceDir string) (*prebuiltAppArchive, error) {
	explicit := strings.TrimSpace(os.Getenv("ARUBA_MANAGER_APP_ARCHIVE"))
	candidate := explicit
	if candidate == "" {
		candidate = filepath.Join(
			filepath.Dir(filepath.Clean(appSourceDir)),
			"prebuilt",
			"aruba-manager-app-source-"+appRelease+".tar.gz",
		)
	}
	_, err := os.Lstat(candidate)
	if err != nil {
		if os.IsNotExist(err) && explicit == "" {
			return nil, nil
		}
		return nil, fmt.Errorf("prebuilt application archive %s: %w", candidate, err)
	}
	archive, err := verifyPrebuiltAppArchive(candidate)
	if err != nil {
		return nil, fmt.Errorf("prebuilt application archive %s: %w", candidate, err)
	}
	return archive, nil
}

func locateAppSource() (string, error) {
	candidates := []string{}
	if value := strings.TrimSpace(os.Getenv("ARUBA_MANAGER_APP_SOURCE")); value != "" {
		candidates = append(candidates, value)
	}
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(base, "app-source"), filepath.Join(base, "..", "app-source"))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "app-source"))
	}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		candidate = filepath.Clean(candidate)
		if seen[candidate] {
			continue
		}
		seen[candidate] = true
		if err := verifyAppSource(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("Aruba Manager application source was not found next to the installer; extract the complete package before launching")
}

func verifiedAppSourceFiles(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("application source directory is unavailable")
	}
	versionRaw, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(versionRaw)) != appRelease {
		return nil, fmt.Errorf("application source version mismatch")
	}
	manifest, err := os.Open(filepath.Join(root, "SOURCE-MANIFEST.sha256"))
	if err != nil {
		return nil, err
	}
	defer manifest.Close()

	var files []string
	seen := map[string]bool{}
	scanner := bufio.NewScanner(manifest)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) != 64 {
			return nil, fmt.Errorf("invalid source manifest entry")
		}
		rel := strings.TrimPrefix(strings.Join(fields[1:], " "), "*")
		rel = filepath.Clean(filepath.FromSlash(rel))
		if filepath.IsAbs(rel) || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
			return nil, fmt.Errorf("unsafe source manifest path")
		}
		if seen[rel] {
			return nil, fmt.Errorf("duplicate source manifest path %s", rel)
		}
		seen[rel] = true
		path := filepath.Join(root, rel)
		entryInfo, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("manifest file %s: %w", rel, err)
		}
		if !entryInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("manifest entry %s is not a regular file", rel)
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, file)
		closeErr := file.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		expected, err := hex.DecodeString(fields[0])
		if err != nil || !bytes.Equal(h.Sum(nil), expected) {
			return nil, fmt.Errorf("source manifest mismatch for %s", rel)
		}
		files = append(files, rel)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(files) < 10 {
		return nil, fmt.Errorf("application source manifest is unexpectedly small")
	}
	if !seen["SOURCE-MANIFEST.sha256"] {
		files = append(files, "SOURCE-MANIFEST.sha256")
	}
	sort.Strings(files)
	return files, nil
}

func verifyAppSource(root string) error {
	_, err := verifiedAppSourceFiles(root)
	return err
}

func buildAppSourceArchive(root string) ([]byte, error) {
	files, err := verifiedAppSourceFiles(root)
	if err != nil {
		return nil, err
	}

	dirs := map[string]bool{}
	for _, rel := range files {
		parent := filepath.Dir(rel)
		for parent != "." && parent != string(filepath.Separator) && parent != "" {
			dirs[filepath.ToSlash(parent)] = true
			parent = filepath.Dir(parent)
		}
	}
	var dirList []string
	for dir := range dirs {
		dirList = append(dirList, dir)
	}
	sort.Strings(dirList)

	var output bytes.Buffer
	gz, err := gzip.NewWriterLevel(&output, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	fixedTime := time.Unix(0, 0).UTC()
	for _, dir := range dirList {
		header := &tar.Header{
			Name:       strings.TrimSuffix(dir, "/") + "/",
			Mode:       0o755,
			Typeflag:   tar.TypeDir,
			Uid:        0,
			Gid:        0,
			Uname:      "root",
			Gname:      "root",
			ModTime:    fixedTime,
			AccessTime: fixedTime,
			ChangeTime: fixedTime,
		}
		if err := tw.WriteHeader(header); err != nil {
			return nil, err
		}
	}

	var total int64
	for _, rel := range files {
		path := filepath.Join(root, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("unsupported application source object: %s", rel)
		}
		total += info.Size()
		if total > 256<<20 {
			return nil, fmt.Errorf("application source exceeds the 256 MiB safety limit")
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return nil, err
		}
		header.Name = filepath.ToSlash(rel)
		header.Uid = 0
		header.Gid = 0
		header.Uname = "root"
		header.Gname = "root"
		header.ModTime = fixedTime
		header.AccessTime = fixedTime
		header.ChangeTime = fixedTime
		if err := tw.WriteHeader(header); err != nil {
			return nil, err
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(tw, file)
		closeErr := file.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

// locatePrebuiltRadiusImage finds the hosted RADIUS server's container image that ships inside the package (prebuilt/aruba-manager-radius-amd64.tar.gz with its
// SHA-256 sidecar), so that a VM with no access to Docker Hub still gets the server. nil means the package has none (the VM then tries to build it). Like the
// application bundle, a file that is present but wrong is fatal: it must not be quietly replaced by a download.
func locatePrebuiltRadiusImage(appSourceDir string) (*prebuiltImageBundle, error) {
	candidate := filepath.Join(filepath.Dir(filepath.Clean(appSourceDir)), "prebuilt", "aruba-manager-radius-amd64.tar.gz")
	if explicit := strings.TrimSpace(os.Getenv("ARUBA_MANAGER_RADIUS_IMAGE")); explicit != "" {
		candidate = filepath.Clean(explicit)
	}
	if _, err := os.Lstat(candidate); err != nil {
		if os.IsNotExist(err) && os.Getenv("ARUBA_MANAGER_RADIUS_IMAGE") == "" {
			return nil, nil
		}
		return nil, fmt.Errorf("hosted RADIUS image %s: %w", candidate, err)
	}
	image, err := verifyPrebuiltImageBundle(candidate)
	if err != nil {
		return nil, fmt.Errorf("hosted RADIUS image %s: %w", candidate, err)
	}
	return image, nil
}
