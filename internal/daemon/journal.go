package daemon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/scanfile"
)

const (
	defaultRingCapacity    = 2048
	defaultMaxJournalBytes = 64 << 20
	batchSyncInterval      = 1 * time.Second
	batchSyncBytes         = 64 << 10
	journalDirPerm         = 0o700
	journalFilePerm        = 0o600
)

var validSessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidSessionID reports whether id is safe for use as a session directory name.
func ValidSessionID(id string) bool {
	return validSessionIDPattern.MatchString(id)
}

// SessionState is persisted atomically to state.json inside each session directory.
type SessionState struct {
	Info   SessionInfo  `json:"info"`
	Epochs []EpochStart `json:"epochs"`
}

// Journal persists one session's metadata and append-only event stream while
// keeping a bounded ring buffer of recent events in memory.
type Journal struct {
	mu           sync.RWMutex
	dir          string
	eventsPath   string
	statePath    string
	file         *os.File
	state        SessionState
	currentEpoch string
	epochWritten bool
	ring         []JournalEvent
	ringCap      int
	ringStart    int
	ringCount    int

	maxBytes   int64
	fileSize   int64
	dirtyBytes int
	lastSync   time.Time
}

// OpenJournal opens or creates the durable journal for a session under
// <baseDir>/sessions/<id>/.
func OpenJournal(baseDir, sessionID, currentEpoch string, ringCap int) (*Journal, error) {
	if !ValidSessionID(sessionID) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionID)
	}
	if ringCap <= 0 {
		ringCap = defaultRingCapacity
	}

	dir := filepath.Join(baseDir, "sessions", sessionID)
	if err := os.MkdirAll(dir, journalDirPerm); err != nil {
		return nil, fmt.Errorf("create session directory: %w", err)
	}
	_ = os.Chmod(dir, journalDirPerm)

	j := &Journal{
		dir:          dir,
		eventsPath:   filepath.Join(dir, "events.jsonl"),
		statePath:    filepath.Join(dir, "state.json"),
		currentEpoch: currentEpoch,
		ring:         make([]JournalEvent, ringCap),
		ringCap:      ringCap,
		maxBytes:     defaultMaxJournalBytes,
		lastSync:     time.Now(),
	}

	if err := j.loadExisting(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(j.eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, journalFilePerm)
	if err != nil {
		return nil, fmt.Errorf("open events log: %w", err)
	}
	_ = os.Chmod(j.eventsPath, journalFilePerm)
	j.file = f

	return j, nil
}

func (j *Journal) loadExisting() error {
	if raw, err := os.ReadFile(j.statePath); err == nil {
		var st SessionState
		if uErr := json.Unmarshal(raw, &st); uErr == nil {
			j.state = st
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read session state: %w", err)
	}

	f, err := os.Open(j.eventsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read events log: %w", err)
	}
	defer func() { _ = f.Close() }()

	var reader io.Reader = f
	discardFirstLine := false
	if st, sErr := f.Stat(); sErr == nil {
		j.fileSize = st.Size()
		if j.maxBytes > 0 && st.Size() > j.maxBytes {
			if _, seekErr := f.Seek(st.Size()-j.maxBytes, io.SeekStart); seekErr == nil {
				discardFirstLine = true
			}
		}
	}

	seenEpochs := make(map[string]bool, len(j.state.Epochs))
	for _, ep := range j.state.Epochs {
		seenEpochs[ep.Epoch] = true
	}

	var maxSeq uint64
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), MaxLine+1024)
	if discardFirstLine {
		scanner.Scan()
	}
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev JournalEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			// Skip truncated tail line left behind by a crash.
			continue
		}
		if ev.Seq > maxSeq {
			maxSeq = ev.Seq
		}
		if ev.Epoch != "" && !seenEpochs[ev.Epoch] {
			seenEpochs[ev.Epoch] = true
			j.state.Epochs = append(j.state.Epochs, EpochStart{
				Epoch:    ev.Epoch,
				FirstSeq: ev.Seq,
			})
		}
		j.pushRingLocked(ev)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan events log: %w", err)
	}

	if maxSeq > j.state.Info.LastSeq {
		j.state.Info.LastSeq = maxSeq
	}
	return nil
}

func (j *Journal) pushRingLocked(ev JournalEvent) {
	if j.ringCap <= 0 {
		return
	}
	if j.ringCount < j.ringCap {
		idx := (j.ringStart + j.ringCount) % j.ringCap
		j.ring[idx] = ev
		j.ringCount++
		return
	}
	j.ring[j.ringStart] = ev
	j.ringStart = (j.ringStart + 1) % j.ringCap
}

// InitState stores initial session metadata and persists state.json atomically.
func (j *Journal) InitState(info SessionInfo) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	if info.Epoch == "" {
		info.Epoch = j.currentEpoch
	}
	if info.CreatedAt.IsZero() {
		info.CreatedAt = time.Now().UTC()
	}
	info.UpdatedAt = time.Now().UTC()
	j.state.Info = info
	return j.writeStateLocked()
}

// UpdateInfo updates the session metadata and persists state.json atomically.
func (j *Journal) UpdateInfo(fn func(*SessionInfo)) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	fn(&j.state.Info)
	j.state.Info.UpdatedAt = time.Now().UTC()
	return j.writeStateLocked()
}

// Info returns a copy of the session metadata.
func (j *Journal) Info() SessionInfo {
	j.mu.RLock()
	defer j.mu.RUnlock()

	info := j.state.Info
	if info.PendingApproval != nil {
		cp := *info.PendingApproval
		info.PendingApproval = &cp
	}
	info.Requests = slices.Clone(info.Requests)
	info.OutboundCancels = slices.Clone(info.OutboundCancels)
	return info
}

// Epochs returns a copy of the ordered epoch start records.
func (j *Journal) Epochs() []EpochStart {
	j.mu.RLock()
	defer j.mu.RUnlock()

	out := make([]EpochStart, len(j.state.Epochs))
	copy(out, j.state.Epochs)
	return out
}

// Append assigns the next monotonic sequence number under the current daemon
// epoch, appends the event to events.jsonl, updates the ring buffer, and
// persists state.json when an epoch starts.
func (j *Journal) Append(ev JournalEvent) (JournalEvent, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.state.Info.LastSeq++
	ev.Seq = j.state.Info.LastSeq
	ev.Epoch = j.currentEpoch
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	newEpoch := false
	if !j.epochWritten {
		j.epochWritten = true
		found := false
		for _, ep := range j.state.Epochs {
			if ep.Epoch == j.currentEpoch {
				found = true
				break
			}
		}
		if !found {
			j.state.Epochs = append(j.state.Epochs, EpochStart{
				Epoch:    j.currentEpoch,
				FirstSeq: ev.Seq,
			})
			newEpoch = true
		}
	}

	if ev.Data != "" {
		ev.Data, _ = scanfile.Redact(ev.Data)
	}
	if ev.Reason != "" {
		ev.Reason, _ = scanfile.Redact(ev.Reason)
	}

	line, err := json.Marshal(ev)
	if err != nil {
		j.state.Info.LastSeq--
		return JournalEvent{}, fmt.Errorf("encode journal event: %w", err)
	}
	line = append(line, '\n')

	if _, err := j.file.Write(line); err != nil {
		j.state.Info.LastSeq--
		return JournalEvent{}, fmt.Errorf("append journal event: %w", err)
	}
	j.fileSize += int64(len(line))
	j.dirtyBytes += len(line)

	now := time.Now()
	if isDurableEventKind(ev.Kind) || j.dirtyBytes >= batchSyncBytes || now.Sub(j.lastSync) >= batchSyncInterval {
		if err := j.file.Sync(); err != nil {
			return JournalEvent{}, fmt.Errorf("sync journal event: %w", err)
		}
		j.dirtyBytes = 0
		j.lastSync = now
	}

	j.pushRingLocked(ev)
	j.state.Info.Epoch = j.currentEpoch
	j.state.Info.UpdatedAt = ev.Timestamp

	if j.maxBytes > 0 && j.fileSize >= j.maxBytes {
		_ = j.compactLocked()
	}

	if newEpoch {
		if err := j.writeStateLocked(); err != nil {
			return ev, err
		}
	}

	return ev, nil
}

func isDurableEventKind(kind string) bool {
	switch kind {
	case EventKindStatus, EventKindExit, EventKindApprovalRequest, EventKindApprovalResponse, "error":
		return true
	default:
		return false
	}
}

func (j *Journal) compactLocked() error {
	var buf bytes.Buffer
	for i := 0; i < j.ringCount; i++ {
		ev := j.ring[(j.ringStart+i)%j.ringCap]
		line, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}

	if j.file != nil {
		_ = j.file.Sync()
		_ = j.file.Close()
		j.file = nil
	}
	if err := writeFileAtomic(j.eventsPath, buf.Bytes(), journalFilePerm); err != nil {
		f, reopenErr := os.OpenFile(j.eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, journalFilePerm)
		if reopenErr == nil {
			j.file = f
		}
		return err
	}
	f, err := os.OpenFile(j.eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, journalFilePerm)
	if err != nil {
		return err
	}
	_ = os.Chmod(j.eventsPath, journalFilePerm)
	j.file = f
	j.fileSize = int64(buf.Len())
	j.dirtyBytes = 0
	j.lastSync = time.Now()
	return nil
}

// Replay computes the rollback-safe resume sequence for cursor and returns all
// persisted events with seq > resumeAfter in order.
func (j *Journal) Replay(cursor Cursor) (uint64, []JournalEvent, error) {
	j.mu.RLock()
	defer j.mu.RUnlock()

	resumeAfter := ResumeAfter(cursor, j.state.Epochs)
	if resumeAfter >= j.state.Info.LastSeq {
		return resumeAfter, nil, nil
	}

	if j.ringCount > 0 {
		oldest := j.ring[j.ringStart]
		if oldest.Seq <= resumeAfter+1 {
			var out []JournalEvent
			for i := 0; i < j.ringCount; i++ {
				ev := j.ring[(j.ringStart+i)%j.ringCap]
				if ev.Seq > resumeAfter {
					out = append(out, ev)
				}
			}
			return resumeAfter, out, nil
		}
	}

	events, err := j.readDiskAfterLocked(resumeAfter)
	if err != nil {
		return 0, nil, err
	}
	return resumeAfter, events, nil
}

// ReplayAfterSeq returns all persisted events with seq > afterSeq in order.
func (j *Journal) ReplayAfterSeq(afterSeq uint64) ([]JournalEvent, error) {
	j.mu.RLock()
	defer j.mu.RUnlock()

	if afterSeq >= j.state.Info.LastSeq {
		return nil, nil
	}
	if j.ringCount > 0 {
		oldest := j.ring[j.ringStart]
		if oldest.Seq <= afterSeq+1 {
			var out []JournalEvent
			for i := 0; i < j.ringCount; i++ {
				ev := j.ring[(j.ringStart+i)%j.ringCap]
				if ev.Seq > afterSeq {
					out = append(out, ev)
				}
			}
			return out, nil
		}
	}
	return j.readDiskAfterLocked(afterSeq)
}

func (j *Journal) readDiskAfterLocked(afterSeq uint64) ([]JournalEvent, error) {
	f, err := os.Open(j.eventsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open events log for replay: %w", err)
	}
	defer func() { _ = f.Close() }()

	var out []JournalEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), MaxLine+1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev JournalEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan events log for replay: %w", err)
	}
	return out, nil
}

// Close flushes state.json and closes the underlying append-only file.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	var stateErr error
	if j.state.Info.ID != "" {
		stateErr = j.writeStateLocked()
	}
	var closeErr error
	if j.file != nil {
		if j.dirtyBytes > 0 {
			_ = j.file.Sync()
			j.dirtyBytes = 0
		}
		closeErr = j.file.Close()
		j.file = nil
	}
	if closeErr != nil {
		return closeErr
	}
	return stateErr
}

func (j *Journal) writeStateLocked() error {
	data, err := json.MarshalIndent(j.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal session state: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(j.statePath, data, journalFilePerm)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, journalDirPerm); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp file: %w", err)
	}
	return nil
}
