package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const isoSector = 2048

var isoAliasRE = regexp.MustCompile(`^[A-Z0-9_]{1,8}(?:\.[A-Z0-9_]{1,3})?$`)
var rockRidgeNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)

type isoEntry struct {
	Name  string
	Alias string
	Data  []byte
	Path  string
}

type isoFile struct {
	Name   string
	Alias  string
	Data   []byte
	Path   string
	Size   uint32
	Extent uint32
}

func both16(v uint16) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b[0:2], v)
	binary.BigEndian.PutUint16(b[2:4], v)
	return b
}
func both32(v uint32) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:4], v)
	binary.BigEndian.PutUint32(b[4:8], v)
	return b
}
func recordDate(t time.Time) []byte {
	t = t.UTC()
	return []byte{byte(t.Year() - 1900), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), 0}
}
func volumeDate(t time.Time) []byte { return append([]byte(t.UTC().Format("20060102150405")+"00"), 0) }

func suspEntry(signature string, payload []byte) []byte {
	entry := make([]byte, 4+len(payload))
	copy(entry[0:2], []byte(signature))
	entry[2] = byte(len(entry))
	entry[3] = 1
	copy(entry[4:], payload)
	return entry
}

func rockRidgeRootSystemUse() []byte {
	sp := suspEntry("SP", []byte{0xbe, 0xef, 0x00})
	rr := suspEntry("RR", []byte{0x08})
	identifier := []byte("RRIP_1991A")
	description := []byte("THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS")
	source := []byte("IEEE_P1282")
	payload := []byte{byte(len(identifier)), byte(len(description)), byte(len(source)), 1}
	payload = append(payload, identifier...)
	payload = append(payload, description...)
	payload = append(payload, source...)
	er := suspEntry("ER", payload)
	return append(append(sp, rr...), er...)
}

func rockRidgeFileSystemUse(name string) []byte {
	rr := suspEntry("RR", []byte{0x08})
	nmPayload := append([]byte{0x00}, []byte(name)...)
	nm := suspEntry("NM", nmPayload)
	return append(rr, nm...)
}

func dirRecord(extent uint32, size uint32, id []byte, isDir bool, systemUse []byte, now time.Time) ([]byte, error) {
	length := 33 + len(id)
	if len(id)%2 == 0 {
		length++
	}
	length += len(systemUse)
	if length > 255 {
		return nil, fmt.Errorf("ISO directory record is too large")
	}
	r := make([]byte, length)
	r[0] = byte(length)
	copy(r[2:10], both32(extent))
	copy(r[10:18], both32(size))
	copy(r[18:25], recordDate(now))
	if isDir {
		r[25] = 2
	}
	copy(r[28:32], both16(1))
	r[32] = byte(len(id))
	copy(r[33:], id)
	systemUseOffset := 33 + len(id)
	if len(id)%2 == 0 {
		systemUseOffset++
	}
	copy(r[systemUseOffset:], systemUse)
	return r, nil
}

func createISO(path, volume string, entries map[string][]byte) error {
	items := make([]isoEntry, 0, len(entries))
	for name, data := range entries {
		alias := strings.ToUpper(strings.TrimSpace(name))
		items = append(items, isoEntry{Name: name, Alias: alias, Data: data})
	}
	return createRockRidgeISO(path, volume, items)
}

func createRockRidgeISO(path, volume string, entries []isoEntry) error {
	if len(entries) == 0 {
		return fmt.Errorf("ISO requires at least one file")
	}
	now := time.Now().UTC().Truncate(time.Second)
	files := make([]isoFile, 0, len(entries))
	seenAlias := map[string]bool{}
	seenName := map[string]bool{}
	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		alias := strings.ToUpper(strings.TrimSpace(entry.Alias))
		if !rockRidgeNameRE.MatchString(name) {
			return fmt.Errorf("invalid Rock Ridge filename %q", entry.Name)
		}
		if !isoAliasRE.MatchString(alias) {
			return fmt.Errorf("invalid ISO alias %q", entry.Alias)
		}
		if seenAlias[alias] || seenName[name] {
			return fmt.Errorf("duplicate ISO entry %q", name)
		}
		seenAlias[alias] = true
		seenName[name] = true
		if entry.Path != "" && entry.Data != nil {
			return fmt.Errorf("ISO entry %q cannot specify both data and a file path", name)
		}
		size := int64(len(entry.Data))
		if entry.Path != "" {
			info, err := os.Lstat(entry.Path)
			if err != nil {
				return fmt.Errorf("inspect ISO entry %q: %w", name, err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("ISO entry %q source is not a regular file", name)
			}
			size = info.Size()
		}
		if size < 0 || uint64(size) > math.MaxUint32 {
			return fmt.Errorf("ISO entry %q exceeds the ISO-9660 4 GiB file limit", name)
		}
		files = append(files, isoFile{
			Name: name, Alias: alias + ";1", Data: entry.Data, Path: entry.Path, Size: uint32(size),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Alias < files[j].Alias })

	pathLSector := uint32(18)
	pathMSector := uint32(19)
	rootSector := uint32(20)
	next := uint64(21)
	for i := range files {
		if next > math.MaxUint32 {
			return fmt.Errorf("ISO image exceeds the addressable sector range")
		}
		files[i].Extent = uint32(next)
		sectors := (uint64(files[i].Size) + isoSector - 1) / isoSector
		if sectors < 1 {
			sectors = 1
		}
		next += sectors
	}
	if next > math.MaxUint32 {
		return fmt.Errorf("ISO image exceeds the addressable sector range")
	}
	total := uint32(next)

	var root bytes.Buffer
	dot, err := dirRecord(rootSector, isoSector, []byte{0}, true, rockRidgeRootSystemUse(), now)
	if err != nil {
		return err
	}
	dotdot, err := dirRecord(rootSector, isoSector, []byte{1}, true, nil, now)
	if err != nil {
		return err
	}
	root.Write(dot)
	root.Write(dotdot)
	for _, file := range files {
		record, err := dirRecord(file.Extent, file.Size, []byte(file.Alias), false, rockRidgeFileSystemUse(file.Name), now)
		if err != nil {
			return err
		}
		root.Write(record)
	}
	if root.Len() > isoSector {
		return fmt.Errorf("ISO root directory too large")
	}
	rootData := make([]byte, isoSector)
	copy(rootData, root.Bytes())

	pathL := make([]byte, 10)
	pathL[0] = 1
	binary.LittleEndian.PutUint32(pathL[2:6], rootSector)
	binary.LittleEndian.PutUint16(pathL[6:8], 1)
	pathM := make([]byte, 10)
	pathM[0] = 1
	binary.BigEndian.PutUint32(pathM[2:6], rootSector)
	binary.BigEndian.PutUint16(pathM[6:8], 1)

	pvd := make([]byte, isoSector)
	pvd[0] = 1
	copy(pvd[1:6], []byte("CD001"))
	pvd[6] = 1
	padCopy := func(off, count int, value string) {
		b := bytes.Repeat([]byte{' '}, count)
		copy(b, []byte(value))
		copy(pvd[off:off+count], b)
	}
	padCopy(8, 32, "ARUBA MANAGER")
	vol := regexp.MustCompile(`[^A-Z0-9_]`).ReplaceAllString(strings.ToUpper(volume), "_")
	if len(vol) > 32 {
		vol = vol[:32]
	}
	if vol == "" {
		vol = "CIDATA"
	}
	padCopy(40, 32, vol)
	copy(pvd[80:88], both32(total))
	copy(pvd[120:124], both16(1))
	copy(pvd[124:128], both16(1))
	copy(pvd[128:132], both16(isoSector))
	copy(pvd[132:140], both32(uint32(len(pathL))))
	binary.LittleEndian.PutUint32(pvd[140:144], pathLSector)
	binary.BigEndian.PutUint32(pvd[148:152], pathMSector)
	pvdRoot, err := dirRecord(rootSector, isoSector, []byte{0}, true, nil, now)
	if err != nil {
		return err
	}
	copy(pvd[156:190], pvdRoot)
	padCopy(190, 128, "ARUBA MANAGER BOOTSTRAP")
	padCopy(318, 128, "ARUBA MANAGER")
	padCopy(446, 128, "ARUBA MANAGER V0.1.4.14-alpha.1")
	stamp := volumeDate(now)
	copy(pvd[813:830], stamp)
	copy(pvd[830:847], stamp)
	copy(pvd[847:864], append(bytes.Repeat([]byte{'0'}, 16), 0))
	copy(pvd[864:881], stamp)
	pvd[881] = 1

	term := make([]byte, isoSector)
	term[0] = 255
	copy(term[1:6], []byte("CD001"))
	term[6] = 1
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	write := func(data []byte) error {
		_, err := file.Write(data)
		return err
	}
	if err = write(make([]byte, 16*isoSector)); err != nil {
		return err
	}
	if err = write(pvd); err != nil {
		return err
	}
	if err = write(term); err != nil {
		return err
	}
	block := make([]byte, isoSector)
	copy(block, pathL)
	if err = write(block); err != nil {
		return err
	}
	block = make([]byte, isoSector)
	copy(block, pathM)
	if err = write(block); err != nil {
		return err
	}
	if err = write(rootData); err != nil {
		return err
	}
	for _, entry := range files {
		if entry.Path != "" {
			source, openErr := os.Open(entry.Path)
			if openErr != nil {
				return openErr
			}
			written, copyErr := io.CopyN(file, source, int64(entry.Size))
			closeErr := source.Close()
			if copyErr != nil {
				return fmt.Errorf("write ISO entry %q after %d bytes: %w", entry.Name, written, copyErr)
			}
			if closeErr != nil {
				return closeErr
			}
		} else if err = write(entry.Data); err != nil {
			return err
		}
		padding := (isoSector - int(entry.Size)%isoSector) % isoSector
		if padding > 0 {
			if err = write(make([]byte, padding)); err != nil {
				return err
			}
		}
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
