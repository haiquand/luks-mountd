package storage

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// MountInfoEntry represents a single parsed line from /proc/self/mountinfo.
type MountInfoEntry struct {
	MountID        int
	ParentID       int
	Major          uint32
	Minor          uint32
	Root           string
	MountPoint     string
	MountOptions   []string
	OptionalFields []string
	FSType         string
	Source         string
	SuperOptions   []string
}

// HasSharedPropagation reports whether the mount entry propagates events to a
// peer group (i.e. optional fields contain a "shared:<id>" token).
func (e MountInfoEntry) HasSharedPropagation() bool {
	for _, field := range e.OptionalFields {
		if strings.HasPrefix(field, "shared:") {
			return true
		}
	}
	return false
}

// Mode returns the effective mount mode ("ro" or "rw") derived from mount and
// super options. "ro" takes precedence if present in either option list.
func (e MountInfoEntry) Mode() string {
	hasRW := false
	for _, opt := range e.MountOptions {
		if opt == "ro" {
			return "ro"
		}
		if opt == "rw" {
			hasRW = true
		}
	}
	for _, opt := range e.SuperOptions {
		if opt == "ro" {
			return "ro"
		}
		if opt == "rw" {
			hasRW = true
		}
	}
	if hasRW {
		return "rw"
	}
	return ""
}

// ReadMountInfo reads and parses mountinfo entries from path.
func ReadMountInfo(path string) ([]MountInfoEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return ParseMountInfo(f)
}

// ParseMountInfo parses Linux /proc/self/mountinfo lines from r.
// It handles variable-length optional fields delimited by "-" and decodes
// octal escape sequences (such as \040 for space).
func ParseMountInfo(r io.Reader) ([]MountInfoEntry, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var entries []MountInfoEntry
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		entry, err := parseMountInfoLine(line)
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: %w", lineNo, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func parseMountInfoLine(line string) (MountInfoEntry, error) {
	fields := strings.Fields(line)
	// Minimum: 6 fixed fields + "-" separator + 3 trailing fields (fstype, source, super_options).
	if len(fields) < 10 {
		return MountInfoEntry{}, fmt.Errorf("expected at least 10 fields, got %d", len(fields))
	}

	mountID, err := strconv.Atoi(fields[0])
	if err != nil {
		return MountInfoEntry{}, fmt.Errorf("invalid mount ID %q: %w", fields[0], err)
	}
	parentID, err := strconv.Atoi(fields[1])
	if err != nil {
		return MountInfoEntry{}, fmt.Errorf("invalid parent ID %q: %w", fields[1], err)
	}
	major, minor, err := parseMajorMinor(fields[2])
	if err != nil {
		return MountInfoEntry{}, err
	}

	sep := -1
	for i := 6; i < len(fields); i++ {
		if fields[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 {
		return MountInfoEntry{}, fmt.Errorf("missing '-' separator")
	}
	if sep+3 >= len(fields) {
		return MountInfoEntry{}, fmt.Errorf("missing fields after '-' separator")
	}

	var optionalFields []string
	if sep > 6 {
		optionalFields = append([]string(nil), fields[6:sep]...)
	}

	return MountInfoEntry{
		MountID:        mountID,
		ParentID:       parentID,
		Major:          major,
		Minor:          minor,
		Root:           unescapeMountInfo(fields[3]),
		MountPoint:     unescapeMountInfo(fields[4]),
		MountOptions:   splitCSV(fields[5]),
		OptionalFields: optionalFields,
		FSType:         unescapeMountInfo(fields[sep+1]),
		Source:         unescapeMountInfo(fields[sep+2]),
		SuperOptions:   splitCSV(fields[sep+3]),
	}, nil
}

func parseMajorMinor(s string) (uint32, uint32, error) {
	majStr, minStr, ok := strings.Cut(s, ":")
	if !ok || majStr == "" || minStr == "" {
		return 0, 0, fmt.Errorf("invalid major:minor %q", s)
	}
	maj, err := strconv.ParseUint(majStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid major number %q: %w", majStr, err)
	}
	min, err := strconv.ParseUint(minStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid minor number %q: %w", minStr, err)
	}
	return uint32(maj), uint32(min), nil
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func unescapeMountInfo(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctalDigit(s[i+1]) && isOctalDigit(s[i+2]) && isOctalDigit(s[i+3]) {
			b := ((s[i+1] - '0') << 6) | ((s[i+2] - '0') << 3) | (s[i+3] - '0')
			out = append(out, b)
			i += 3
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

// FindCoveringMount returns the mount entry whose mount point is the longest
// path prefix covering target. When mounts are stacked at the same mount point,
// the last (topmost) entry wins.
func FindCoveringMount(entries []MountInfoEntry, target string) (MountInfoEntry, bool) {
	cleanTarget := filepath.Clean(target)
	var best MountInfoEntry
	bestLen := -1
	found := false

	for _, e := range entries {
		mp := filepath.Clean(e.MountPoint)
		if !mountPointCovers(mp, cleanTarget) {
			continue
		}
		if len(mp) >= bestLen {
			best = e
			bestLen = len(mp)
			found = true
		}
	}
	return best, found
}

// FindTopMountAt returns the last (topmost) mount entry whose mount point
// exactly matches filepath.Clean(target).
func FindTopMountAt(entries []MountInfoEntry, target string) (MountInfoEntry, bool) {
	cleanTarget := filepath.Clean(target)
	for i := len(entries) - 1; i >= 0; i-- {
		if filepath.Clean(entries[i].MountPoint) == cleanTarget {
			return entries[i], true
		}
	}
	return MountInfoEntry{}, false
}

// CheckSharedPropagation parses mountInfoPath and reports whether the longest
// prefix mount covering target has shared propagation ("shared:<id>").
func CheckSharedPropagation(mountInfoPath, target string) (bool, error) {
	entries, err := ReadMountInfo(mountInfoPath)
	if err != nil {
		return false, err
	}
	entry, ok := FindCoveringMount(entries, target)
	if !ok {
		return false, nil
	}
	return entry.HasSharedPropagation(), nil
}

func mountPointCovers(mountPoint, target string) bool {
	if mountPoint == "/" {
		return strings.HasPrefix(target, "/")
	}
	return target == mountPoint || strings.HasPrefix(target, mountPoint+"/")
}
