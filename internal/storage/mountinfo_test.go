package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMountInfo(t *testing.T) {
	t.Parallel()

	sample := strings.Join([]string{
		// 0 optional fields
		`21 1 0:19 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw`,
		// 1 optional field (shared)
		`35 21 253:3 / /mnt/cold\040drive rw,noatime shared:12 - ext4 /dev/dm-3 rw,errors=remount-ro`,
		// Multiple optional fields + escaped chars + stacked mount at same path
		`42 35 253:7 /sub\040root /mnt/cold\040drive ro,noatime shared:15 master:2 propagate_from:2 unbindable - ext4 /dev/mapper/luks\134cold rw`,
		// Root bind mount base with Root != "/"
		`50 21 8:2 /share/cold /mnt/cold rw,relatime shared:7 - ext4 /dev/sda2 rw`,
	}, "\n")

	entries, err := ParseMountInfo(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseMountInfo failed: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d", len(entries))
	}

	// Entry 0: zero optional fields.
	if len(entries[0].OptionalFields) != 0 || entries[0].FSType != "proc" || entries[0].Source != "proc" {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[0].HasSharedPropagation() {
		t.Fatal("entry[0] should not have shared propagation")
	}

	// Entry 1: dm-3 major:minor + \040 space escape + 1 optional field.
	if entries[1].Major != 253 || entries[1].Minor != 3 {
		t.Fatalf("entry[1] major:minor = %d:%d, want 253:3", entries[1].Major, entries[1].Minor)
	}
	if entries[1].MountPoint != "/mnt/cold drive" {
		t.Fatalf("entry[1] mount point = %q, want %q", entries[1].MountPoint, "/mnt/cold drive")
	}
	if !entries[1].HasSharedPropagation() {
		t.Fatal("entry[1] should have shared propagation")
	}
	if entries[1].Mode() != "rw" {
		t.Fatalf("entry[1] mode = %q, want rw", entries[1].Mode())
	}

	// Entry 2: multiple optional fields + backslash escape + ro mode.
	if len(entries[2].OptionalFields) != 4 {
		t.Fatalf("entry[2] optional fields = %v, want 4 items", entries[2].OptionalFields)
	}
	if entries[2].Root != "/sub root" {
		t.Fatalf("entry[2] root = %q, want %q", entries[2].Root, "/sub root")
	}
	if entries[2].Source != `/dev/mapper/luks\cold` {
		t.Fatalf("entry[2] source = %q, want %q", entries[2].Source, `/dev/mapper/luks\cold`)
	}
	if entries[2].Mode() != "ro" {
		t.Fatalf("entry[2] mode = %q, want ro (mount opt overrides super opt rw)", entries[2].Mode())
	}

	// Stacked mount lookup returns topmost (last) entry.
	top, ok := FindTopMountAt(entries, "/mnt/cold drive")
	if !ok || top.MountID != 42 {
		t.Fatalf("FindTopMountAt got (%+v, %v), want mount ID 42", top, ok)
	}

	// Covering mount longest-prefix & stacked winner.
	cov, ok := FindCoveringMount(entries, "/mnt/cold drive/nested/file")
	if !ok || cov.MountID != 42 {
		t.Fatalf("FindCoveringMount got (%+v, %v), want mount ID 42", cov, ok)
	}

	// Prefix boundary check: /mnt/cold2 must NOT match /mnt/cold.
	if cov2, ok := FindCoveringMount(entries, "/mnt/cold2"); ok {
		t.Fatalf("expected no covering mount for /mnt/cold2, got %+v", cov2)
	}
}

func TestMountInfoModePrecedence(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		entry MountInfoEntry
		want  string
	}{
		{
			name:  "mount ro overrides super rw",
			entry: MountInfoEntry{MountOptions: []string{"ro", "noatime"}, SuperOptions: []string{"rw"}},
			want:  "ro",
		},
		{
			name:  "super ro overrides mount rw",
			entry: MountInfoEntry{MountOptions: []string{"rw", "noatime"}, SuperOptions: []string{"ro"}},
			want:  "ro",
		},
		{
			name:  "rw only",
			entry: MountInfoEntry{MountOptions: []string{"rw"}, SuperOptions: []string{"rw"}},
			want:  "rw",
		},
		{
			name:  "neither",
			entry: MountInfoEntry{MountOptions: []string{"noatime"}, SuperOptions: []string{"errors=continue"}},
			want:  "",
		},
	}
	for _, tc := range cases {
		if got := tc.entry.Mode(); got != tc.want {
			t.Errorf("%s: Mode() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestParseMountInfoErrors(t *testing.T) {
	t.Parallel()

	bad := []string{
		"too few fields - ext4 /dev/sda rw",
		"abc 1 8:1 / / rw - ext4 /dev/sda rw",
		"1 abc 8:1 / / rw - ext4 /dev/sda rw",
		"1 2 baddev / / rw - ext4 /dev/sda rw",
		"1 2 8:1 / / rw shared:1 ext4 /dev/sda rw",
		"1 2 8:1 / / rw - ext4 /dev/sda",
	}
	for _, line := range bad {
		if _, err := ParseMountInfo(strings.NewReader(line)); err == nil {
			t.Errorf("expected error for malformed line %q", line)
		}
	}
}

func TestCheckSharedPropagation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "mountinfo")
	content := strings.Join([]string{
		`10 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw`,
		`20 10 8:2 / /mnt rw,relatime shared:42 - ext4 /dev/sda2 rw`,
		`30 20 8:3 / /mnt/private rw,relatime - ext4 /dev/sda3 rw`,
		`40 20 8:4 / /mnt/shared rw,relatime master:1 shared:99 - ext4 /dev/sda4 rw`,
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write mountinfo: %v", err)
	}

	shared, err := CheckSharedPropagation(path, "/mnt/shared/sub")
	if err != nil || !shared {
		t.Fatalf("expected shared=true for /mnt/shared/sub, got (%v, %v)", shared, err)
	}
	shared, err = CheckSharedPropagation(path, "/mnt/private/sub")
	if err != nil || shared {
		t.Fatalf("expected shared=false for /mnt/private/sub, got (%v, %v)", shared, err)
	}
	shared, err = CheckSharedPropagation(path, "/mnt/cold")
	if err != nil || !shared {
		t.Fatalf("expected shared=true inherited from /mnt, got (%v, %v)", shared, err)
	}
	if _, err := CheckSharedPropagation(filepath.Join(dir, "missing"), "/mnt"); err == nil {
		t.Fatal("expected error for missing mountinfo file")
	}
}

func TestCheckSentinelWithOpenRoot(t *testing.T) {
	t.Parallel()

	mountRoot := t.TempDir()
	outsideDir := t.TempDir()

	outsideFile := filepath.Join(outsideDir, "secret-sentinel")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	insideDir := filepath.Join(mountRoot, "meta")
	if err := os.MkdirAll(insideDir, 0o700); err != nil {
		t.Fatalf("mkdir insideDir: %v", err)
	}
	insideFile := filepath.Join(insideDir, ".sentinel")
	if err := os.WriteFile(insideFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write inside sentinel: %v", err)
	}

	// Symlink escaping outside mountRoot.
	escapeLink := filepath.Join(mountRoot, "escape-link")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Fatalf("symlink escape file: %v", err)
	}
	// Symlink directory escaping outside mountRoot.
	escapeDirLink := filepath.Join(mountRoot, "escape-dir")
	if err := os.Symlink(outsideDir, escapeDirLink); err != nil {
		t.Fatalf("symlink escape dir: %v", err)
	}

	ok, err := checkSentinelWithOpenRoot(mountRoot, "")
	if err != nil || !ok {
		t.Fatalf("empty sentinel should succeed, got (%v, %v)", ok, err)
	}

	ok, err = checkSentinelWithOpenRoot(mountRoot, "meta/.sentinel")
	if err != nil || !ok {
		t.Fatalf("valid sentinel should succeed, got (%v, %v)", ok, err)
	}

	ok, err = checkSentinelWithOpenRoot(mountRoot, "meta/missing")
	if err != nil || ok {
		t.Fatalf("missing sentinel should return (false, nil), got (%v, %v)", ok, err)
	}

	ok, err = checkSentinelWithOpenRoot(mountRoot, "escape-link")
	if ok || !errors.Is(err, ErrSentinelMissing) {
		t.Fatalf("escaping symlink file must be blocked with ErrSentinelMissing, got (%v, %v)", ok, err)
	}

	ok, err = checkSentinelWithOpenRoot(mountRoot, "escape-dir/secret-sentinel")
	if ok || !errors.Is(err, ErrSentinelMissing) {
		t.Fatalf("escaping symlink dir must be blocked with ErrSentinelMissing, got (%v, %v)", ok, err)
	}
}
