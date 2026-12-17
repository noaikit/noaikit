package vault

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func write(t *testing.T, path string, b []byte) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0700))
	must(t, os.WriteFile(path, b, 0600))
}
func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}
func blobs(t *testing.T, root string) []string {
	t.Helper()
	b, err := filepath.Glob(filepath.Join(root, "*.nklock"))
	must(t, err)
	return b
}
func secret(t *testing.T) []byte {
	p := make([]byte, 32)
	_, err := rand.Read(p)
	must(t, err)
	t.Cleanup(func() { clear(p) })
	return p
}
func open(t *testing.T, root string, pw []byte, rec bool) *Vault {
	t.Helper()
	v, err := Open(root, pw, rec)
	must(t, err)
	t.Cleanup(v.Close)
	return v
}
func sample(t *testing.T) (string, []byte, string) {
	t.Helper()
	root := t.TempDir()
	write(t, filepath.Join(root, "sample"), []byte("test content"))
	pw := secret(t)
	key, err := Lock(root, pw, nil)
	must(t, err)
	return root, pw, key
}

func TestRoundTrip(t *testing.T) {
	root := t.TempDir()
	pw := secret(t)
	files := map[string][]byte{
		"empty":    {},
		"boundary": bytes.Repeat([]byte{1}, 65536),
		"over":     bytes.Repeat([]byte{2}, 65537),
		strings.Repeat("deep/", 12) + "雪 # & (1)!.jpg": bytes.Repeat([]byte{3}, 3*65536+97),
		"secrets/.env": []byte("fixture"),
		"ordinary.tmp": []byte("keep"),
	}
	var want []string
	for name, b := range files {
		write(t, filepath.Join(root, name), b)
		want = append(want, name)
	}
	sort.Strings(want)
	must(t, os.Chmod(filepath.Join(root, "boundary"), 0751))
	count := 0
	progress := func(done, total int) {
		count++
		if done != count || total != len(files) {
			t.Fatal("invalid progress")
		}
	}
	key, err := Lock(root, pw, progress)
	must(t, err)
	if len(key) != 39 || count != len(files) {
		t.Fatal("recovery or progress")
	}
	v := open(t, root, pw, false)
	m := v.meta
	if m.Version != 2 || m.Time != 3 || m.Memory != 65536 || m.Threads != 4 || len(m.WrappedByPass) != 72 || len(m.WrappedByRecovery) != 72 {
		t.Fatal("format changed")
	}
	names, err := v.List()
	must(t, err)
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("unexpected names %q", names)
	}
	for _, name := range names {
		var out bytes.Buffer
		must(t, v.View(name, &out))
		if !bytes.Equal(out.Bytes(), files[name]) {
			t.Fatal("view mismatch")
		}
		if _, err = os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatal("plaintext exposed")
		}
	}
	if err = v.View("missing", &bytes.Buffer{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing path")
	}
	count = 0
	n, err := v.Verify(progress)
	must(t, err)
	if n != len(files) || n != count {
		t.Fatal("wrong count")
	}
	entries, err := os.ReadDir(root)
	must(t, err)
	if len(entries) != n+1 {
		t.Fatal("read-only operation left files")
	}
	sizes := []int{}
	for _, path := range blobs(t, root) {
		b := read(t, path)
		if string(b[:4]) != "VLK2" || len(filepath.Base(path)) != 32+len(".nklock") {
			t.Fatal("blob naming")
		}
		off := 24 + int(binary.BigEndian.Uint32(b[20:24]))
		size := 0
		for {
			flag := b[off]
			length := int(binary.BigEndian.Uint32(b[off+1 : off+5]))
			if length < 16 || length > 65552 || (flag == 0 && length != 65552) {
				t.Fatal("bad frame")
			}
			size += length - 16
			off += 5 + length
			if flag == 1 {
				break
			}
		}
		if off != len(b) {
			t.Fatal("trailing bytes")
		}
		sizes = append(sizes, size)
	}
	sort.Ints(sizes)
	if !reflect.DeepEqual(sizes, []int{0, 4, 7, 65536, 65537, 3*65536 + 97}) {
		t.Fatal(sizes)
	}
	count = 0
	must(t, v.Unlock(progress))
	for name, b := range files {
		if !bytes.Equal(b, read(t, filepath.Join(root, name))) {
			t.Fatal("restore mismatch")
		}
	}
	st, err := os.Stat(filepath.Join(root, "boundary"))
	must(t, err)
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0751 {
		t.Fatal(st.Mode())
	}
	if _, err = os.Stat(filepath.Join(root, metaFile)); !os.IsNotExist(err) {
		t.Fatal("metadata remains")
	}
}

func TestCredentialsAndRotation(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		root, pw, key := sample(t)
		next := secret(t)
		if _, err := Open(root, next, false); !errors.Is(err, ErrCredential) {
			t.Fatal("wrong passphrase")
		}
		if _, err := Open(root, []byte(strings.Repeat("A", 32)), true); !errors.Is(err, ErrCredential) {
			t.Fatal("wrong recovery")
		}
		credential := pw
		if recovery {
			credential = []byte(strings.ToLower(key))
			defer clear(credential)
		}
		v := open(t, root, credential, recovery)
		path := blobs(t, root)[0]
		before := read(t, path)
		old := v.meta
		must(t, v.Passwd(next))
		if bytes.Equal(old.PassSalt, v.meta.PassSalt) || !bytes.Equal(old.WrappedByRecovery, v.meta.WrappedByRecovery) || !bytes.Equal(old.RecoverySalt, v.meta.RecoverySalt) || !bytes.Equal(before, read(t, path)) {
			t.Fatal("incorrect rotation")
		}
		k := v.key
		v.Close()
		if !bytes.Equal(k, make([]byte, 32)) {
			t.Fatal("master key not cleared")
		}
		if _, err := Open(root, pw, false); !errors.Is(err, ErrCredential) {
			t.Fatal("old passphrase accepted")
		}
		v = open(t, root, next, false)
		if recovery {
			v.Close()
			rec := []byte(key)
			defer clear(rec)
			v = open(t, root, rec, true)
		}
		must(t, v.Unlock(nil))
		if string(read(t, filepath.Join(root, "sample"))) != "test content" {
			t.Fatal("bad unlock")
		}
	}
}

func TestTampering(t *testing.T) {
	root := t.TempDir()
	pw := secret(t)
	for _, name := range []string{"one", "two"} {
		write(t, filepath.Join(root, name), bytes.Repeat([]byte(name), 70000))
	}
	_, err := Lock(root, pw, nil)
	must(t, err)
	paths := blobs(t, root)
	a, b := read(t, paths[0]), read(t, paths[1])
	off := 24 + int(binary.BigEndian.Uint32(a[20:24]))
	v := open(t, root, pw, false)
	for _, attack := range []string{"header", "chunk", "truncation", "trailing", "swap", "flag", "reorder"} {
		t.Run(attack, func(t *testing.T) {
			changed := bytes.Clone(a)
			switch attack {
			case "header":
				changed[24] ^= 1
			case "chunk":
				changed[off+5] ^= 1
			case "truncation":
				changed = changed[:len(a)-1]
			case "trailing":
				changed = append(changed, 1)
			case "swap":
				changed = b
				write(t, paths[1], a)
			case "flag":
				changed[off] ^= 1
			case "reorder":
				copy(changed[off:], a[off+65557:off+2*65557])
			}
			write(t, paths[0], changed)
			defer write(t, paths[0], a)
			defer write(t, paths[1], b)
			if _, err := v.Verify(nil); !errors.Is(err, ErrIntegrity) {
				t.Fatal("failed to detect tampering")
			}
			if err := v.Unlock(nil); !errors.Is(err, ErrIntegrity) {
				t.Fatal("unsafe restore")
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 3 {
				t.Fatal("partial unlock")
			}
		})
	}
}

func TestInterruptedWrites(t *testing.T) {
	root, pw, _ := sample(t)
	path := blobs(t, root)[0]
	must(t, os.Rename(path, path+".tmp"))
	write(t, filepath.Join(root, "sample.nklocktmp"), []byte("test"))
	write(t, filepath.Join(root, metaFile+".tmp"), read(t, filepath.Join(root, metaFile)))
	v := open(t, root, pw, false)
	must(t, v.Unlock(nil))
	entries, err := os.ReadDir(root)
	must(t, err)
	if len(entries) != 1 || string(read(t, filepath.Join(root, "sample"))) != "test content" {
		t.Fatal("resume failed")
	}
}
func TestConflictPreservesBothCopies(t *testing.T) {
	for _, name := range []string{"sample", "sample.nklocktmp", metaFile + ".tmp"} {
		root, pw, _ := sample(t)
		path := filepath.Join(root, name)
		write(t, path, []byte("other data"))
		v := open(t, root, pw, false)
		if !errors.Is(v.Unlock(nil), ErrConflict) {
			t.Fatal("conflict missed")
		}
		if string(read(t, path)) != "other data" || len(blobs(t, root)) != 1 {
			t.Fatal("data lost")
		}
	}
}
func TestUntrustedMetadata(t *testing.T) {
	root, pw, _ := sample(t)
	m, err := loadVaultMeta(root)
	must(t, err)
	m.Memory = 0xffffffff
	raw, err := json.Marshal(m)
	must(t, err)
	write(t, filepath.Join(root, metaFile), raw)
	if _, err = Open(root, pw, false); !errors.Is(err, ErrFormat) {
		t.Fatal("accepted arbitrary KDF cost")
	}
}
func TestTimer(t *testing.T) {
	root, pw, key := sample(t)
	pass := bytes.Clone(pw)
	must(t, TimedUnlock(root, pass, 100*time.Millisecond, func() {
		state, expiry, err := Status(root)
		must(t, err)
		if state != "Timed" || expiry == 0 || !bytes.Equal(pass, make([]byte, len(pass))) {
			t.Fatal("missing timer or password retained")
		}
		write(t, filepath.Join(root, "sample"), []byte("edited"))
	}))
	state, _, err := Status(root)
	must(t, err)
	if state != "Locked" {
		t.Fatal(state)
	}
	rec := []byte(key)
	defer clear(rec)
	must(t, open(t, root, rec, true).Unlock(nil))
	if string(read(t, filepath.Join(root, "sample"))) != "edited" {
		t.Fatal("timer lost edits")
	}
}

func TestOriginalNamedLikeTemp(t *testing.T) {
	root := t.TempDir()
	pw := secret(t)
	content := map[string]string{"sample": "test content", "sample.nklocktmp": "test", "folder.nklocktmp/item": "nested", "folder": "hello"}
	for name, data := range content {
		write(t, filepath.Join(root, name), []byte(data))
	}
	_, err := Lock(root, pw, nil)
	must(t, err)
	must(t, open(t, root, pw, false).Unlock(nil))
	for name, data := range content {
		if string(read(t, filepath.Join(root, name))) != data {
			t.Fatal("lost file", name)
		}
	}
}

func TestInterruptedMetadataRename(t *testing.T) {
	root, pw, _ := sample(t)
	path := filepath.Join(root, metaFile)
	must(t, os.Rename(path, path+".tmp"))
	v := open(t, root, pw, false)
	_, err := v.List()
	must(t, err)
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("read operation modified disk")
	}
	must(t, v.Unlock(nil))
	if string(read(t, filepath.Join(root, "sample"))) != "test content" {
		t.Fatal("missing file")
	}
}

func TestTruncatedEncryptionTemp(t *testing.T) {
	root, pw, _ := sample(t)
	path := blobs(t, root)[0]
	raw := read(t, path)
	must(t, os.Rename(path, path+".tmp"))
	must(t, os.Truncate(path+".tmp", int64(len(raw)-1)))
	v := open(t, root, pw, false)
	if err := v.Unlock(nil); err == nil {
		t.Fatal("discarded only copy")
	}
	write(t, filepath.Join(root, "sample"), []byte("test content"))
	must(t, v.Unlock(nil))
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp not cleared")
	}
}

func TestSymlinkAndConcurrentOperation(t *testing.T) {
	root, pw, _ := sample(t)
	v := open(t, root, pw, false)
	if other, err := Open(root, pw, false); err == nil {
		other.Close()
		t.Fatal("unprotected concurrent operation")
	}
	if runtime.GOOS == "windows" {
		return
	}
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, outside, []byte("unchanged"))
	must(t, os.Symlink(outside, filepath.Join(root, "sample.nklocktmp")))
	if !errors.Is(v.Unlock(nil), ErrConflict) || string(read(t, outside)) != "unchanged" {
		t.Fatal("symlink followed")
	}
}

func TestManualRelock(t *testing.T) {
	root, pw, _ := sample(t)
	must(t, TimedUnlock(root, bytes.Clone(pw), 150*time.Millisecond, func() {
		key, err := Lock(root, pw, nil)
		must(t, err)
		if key != "" {
			t.Fatal("unexpected recovery rotation")
		}
	}))
	must(t, open(t, root, pw, false).Unlock(nil))
}

func TestTimedUnlockPreflight(t *testing.T) {
	root, pw, _ := sample(t)
	for _, name := range []string{timerFile + ".tmp", "unrelated"} {
		path := filepath.Join(root, name)
		write(t, path, []byte("unrelated data"))
		armed := false
		err := TimedUnlock(root, bytes.Clone(pw), time.Millisecond, func() { armed = true })
		if !errors.Is(err, ErrConflict) || armed {
			t.Fatalf("timer should refuse %s before restoring, got %v", name, err)
		}
		if string(read(t, path)) != "unrelated data" || len(blobs(t, root)) != 1 {
			t.Fatal("changed input on failure")
		}
		if _, err := os.Stat(filepath.Join(root, "sample")); !os.IsNotExist(err) {
			t.Fatal("plaintext exposed before timer setup")
		}
		must(t, os.Remove(path))
	}
}

func TestRestoreRechecksPublishedOutputs(t *testing.T) {
	root, pw, _ := sample(t)
	v := open(t, root, pw, false)
	path := filepath.Join(root, "sample")
	err := v.Unlock(func(done, total int) { must(t, os.Remove(path)) })
	if !errors.Is(err, ErrConflict) || len(blobs(t, root)) != 1 {
		t.Fatalf("lost ciphertext after destination disappeared: %v", err)
	}
	must(t, v.Unlock(nil))
	if string(read(t, path)) != "test content" {
		t.Fatal("retry failed")
	}
}

func TestRestoreConflictBeforeFirstOutput(t *testing.T) {
	root := t.TempDir()
	pw := secret(t)
	for _, name := range []string{"one", "two"} {
		write(t, filepath.Join(root, name), []byte(name))
	}
	_, err := Lock(root, pw, nil)
	must(t, err)
	v := open(t, root, pw, false)
	var names []string
	_, err = v.each(func(_ cipher.AEAD, b blob, _ *os.File) error { names = append(names, b.path); return nil }, nil)
	must(t, err)
	write(t, filepath.Join(root, names[1]), []byte("unrelated data"))
	if err = v.Unlock(nil); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, names[0])); !os.IsNotExist(err) {
		t.Fatal("partial plaintext left despite known conflict")
	}
}

func TestLockReportsConcurrentChange(t *testing.T) {
	root := t.TempDir()
	pw := secret(t)
	write(t, filepath.Join(root, "one"), []byte("data"))
	_, err := Lock(root, pw, func(done, total int) { write(t, filepath.Join(root, "new"), []byte("later")) })
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("reported success with plaintext still present: %v", err)
	}
	must(t, open(t, root, pw, false).Unlock(nil))
	if string(read(t, filepath.Join(root, "new"))) != "later" {
		t.Fatal("lost new file")
	}
}

func TestStagedTimerRecovery(t *testing.T) {
	root, pw, _ := sample(t)
	v := open(t, root, pw, false)
	temp := filepath.Join(root, timerFile+".tmp")
	marker, err := json.Marshal(timer{time.Now().UnixMilli(), make([]byte, 16)})
	must(t, err)
	stop := errors.New("simulated interrupted timer")
	err = v.restoreAll(nil, func() error {
		must(t, writeSynced(temp, marker, 0600))
		return stop
	})
	if !errors.Is(err, stop) || len(blobs(t, root)) != 1 {
		t.Fatal("removed blobs before timer was ready")
	}
	must(t, v.Unlock(nil))
	if _, err = os.Stat(temp); !os.IsNotExist(err) {
		t.Fatal("staged timer left behind")
	}
	if string(read(t, filepath.Join(root, "sample"))) != "test content" {
		t.Fatal("missing data")
	}
}

func TestAmbiguousRestoreSibling(t *testing.T) {
	root, pw, _ := sample(t)
	path := filepath.Join(root, "sample")
	tmp := path + ".nklocktmp"
	write(t, path, []byte("test content"))
	write(t, tmp, []byte("test"))
	v := open(t, root, pw, false)
	if err := v.Unlock(nil); !errors.Is(err, ErrConflict) {
		t.Fatal("unrelated prefix was treated as disposable")
	}
	if string(read(t, tmp)) != "test" || len(blobs(t, root)) != 1 {
		t.Fatal("lost a copy")
	}
	must(t, os.Remove(tmp))
	must(t, os.Link(path, tmp))
	must(t, v.Unlock(nil))
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("temporary hard link left behind")
	}
}
