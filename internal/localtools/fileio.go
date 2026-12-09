package localtools

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// lineEnding is the line ending style of a file.
type lineEnding int

const (
	eolLF lineEnding = iota
	eolCRLF
	eolMixed
)

// textFile is an existing UTF-8 text file loaded for a change.
type textFile struct {
	text string // without the byte-order mark, line endings as in the file
	bom  bool
	eol  lineEnding
	mode fs.FileMode
	hash [32]byte
}

// statTarget returns the file info of a path that a change will replace, refusing links, folders and special
// files. exists is false when the file does not exist yet.
func statTarget(path string) (info fs.FileInfo, exists bool, err error) {
	info, err = os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, _ := os.Readlink(path)
		return nil, true, fmt.Errorf("%w to %s; change %s instead", ErrSymlinkTarget, target, target)
	case info.IsDir():
		return nil, true, ErrIsDirectory
	case !info.Mode().IsRegular():
		return nil, true, ErrNotRegular
	case info.Size() > maxChangeFileBytes:
		return nil, true, fmt.Errorf("%w: %d bytes; files over %d bytes cannot be changed", ErrTooLarge, info.Size(),
			maxChangeFileBytes)
	}
	return info, true, nil
}

// loadText reads an existing file for a change.
func loadText(path string, info fs.FileInfo) (textFile, error) {
	if info.Mode().Perm()&0o200 == 0 {
		return textFile{}, ErrReadOnlyFile
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return textFile{}, err
	}
	tf := textFile{mode: info.Mode().Perm(), hash: sha256.Sum256(data)}
	if rest, ok := bytes.CutPrefix(data, utf8BOM); ok {
		tf.bom = true
		data = rest
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return textFile{}, ErrBinary
	}
	if !utf8.Valid(data) {
		return textFile{}, ErrNotUTF8
	}
	tf.text = string(data)
	tf.eol = detectLineEnding(tf.text)
	return tf, nil
}

func detectLineEnding(s string) lineEnding {
	crlf := strings.Count(s, "\r\n")
	lf := strings.Count(s, "\n")
	switch crlf {
	case 0:
		return eolLF
	case lf:
		return eolCRLF
	default:
		return eolMixed
	}
}

// encode returns the bytes to write for text in the style of tf: each LF becomes CRLF in a CRLF file, and the
// byte-order mark is kept. In a CRLF file, text has LF line endings (see normalizeEOL), so a CR before an LF is a CR
// of the file that stays.
func (tf textFile) encode(text string) []byte {
	if tf.eol == eolCRLF {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	if tf.bom {
		return append(append([]byte(nil), utf8BOM...), text...)
	}
	return []byte(text)
}

func toCRLF(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// pinFileID makes info hold the identity of the file now. On Windows, os.SameFile reads the file ID of a stat result
// on first use by opening the path again, so without this a file put in place later would be compared instead.
func pinFileID(info fs.FileInfo) fs.FileInfo {
	os.SameFile(info, info)
	return info
}

// openChecked opens a file for reading that was checked as want. open gets the flags to use. The open does not wait,
// so a pipe or device put in place of the file after the check cannot block it. The file is refused with
// ErrPathChanged when it is not a regular file or is not the file that want describes.
func openChecked(open func(flag int) (*os.File, error), want fs.FileInfo) (*os.File, error) {
	f, err := open(os.O_RDONLY | openNoWait)
	if err != nil {
		return nil, err
	}
	got, err := f.Stat()
	if err != nil || !got.Mode().IsRegular() || !os.SameFile(want, got) {
		_ = f.Close()
		return nil, ErrPathChanged
	}
	return f, nil
}

// fileHash returns the sha256 of a file, or false when it cannot be read.
func fileHash(path string) ([32]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(data), true
}

// writeAtomic writes data to a temporary file next to path and renames it over path. The file operations go
// through an os.Root opened at base, so a symbolic link swapped in after the permission decision cannot move the
// write outside base. mode is the permission bits of the file that is replaced; it is nil for a new file, which gets
// 0666 less the umask.
func writeAtomic(base, path string, data []byte, mode *fs.FileMode) error {
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		base, rel = filepath.Dir(path), filepath.Base(path)
		if err := os.MkdirAll(base, 0o755); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	dir := filepath.Dir(rel)
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(rel)+".nullify-"+hex.EncodeToString(suffix[:]))
	perm := fs.FileMode(0o666)
	if mode != nil {
		perm = 0o600
	}
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if err := writeAndClose(f, data); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if mode != nil {
		if err := root.Chmod(tmp, *mode); err != nil {
			_ = root.Remove(tmp)
			return err
		}
	}
	if err := root.Rename(tmp, rel); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

func writeAndClose(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// readRecord is what the ledger knows about a file read or written in this turn. A file is read when a read of its
// current content showed at least part of it. It is complete when the reads of its current content showed every line
// in full, or when this turn wrote it.
type readRecord struct {
	hash     [32]byte
	read     bool
	complete bool
	seen     []lineSpan
}

// lineSpan is a range of lines, from first to last, that a read showed in full.
type lineSpan struct {
	first, last int
}

// addRead returns the record after a read of a file of total lines with the given hash. shown is the spans of lines
// that the read showed in full, and partly reports that it showed part of a line. A read of changed content starts a
// new record.
func (r readRecord) addRead(hash [32]byte, shown []lineSpan, partly bool, total int) readRecord {
	if r.hash != hash {
		r = readRecord{hash: hash}
	}
	for _, s := range shown {
		r.seen = mergeSpan(r.seen, s)
	}
	r.read = r.read || partly || len(shown) > 0 || total == 0
	r.complete = r.complete || total == 0 || (len(r.seen) == 1 && r.seen[0].first <= 1 && r.seen[0].last >= total)
	return r
}

// mergeSpan adds s to the sorted, separate spans and joins the spans that touch.
func mergeSpan(spans []lineSpan, s lineSpan) []lineSpan {
	all := append(append([]lineSpan(nil), spans...), s)
	sort.Slice(all, func(i, j int) bool { return all[i].first < all[j].first })
	merged := []lineSpan{all[0]}
	for _, sp := range all[1:] {
		top := &merged[len(merged)-1]
		if sp.first <= top.last+1 {
			top.last = max(top.last, sp.last)
			continue
		}
		merged = append(merged, sp)
	}
	return merged
}

// ledger holds the files read or written in the current turn. The executor runs one call at a time, so it needs
// no lock.
type ledger map[string]readRecord

// check returns nil when the file at path was read in this turn and has not changed since. whole also needs reads
// that showed every line in full.
func (l ledger) check(path string, current [32]byte, whole bool) error {
	rec, ok := l[path]
	switch {
	case !ok && whole:
		return ErrNotReadInFull
	case !ok:
		return ErrNotRead
	case rec.hash != current:
		return ErrFileChanged
	case whole && !rec.complete:
		return ErrNotReadInFull
	case !rec.read && !rec.complete:
		return ErrNotRead
	}
	return nil
}
