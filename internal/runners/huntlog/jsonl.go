package huntlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/runners/shared"
)

// Open returns a Log backed by a JSONL file at path. The file and its parent
// directory are created on first Append if they do not exist.
func Open(path string) (Log, error) {
	return OpenWithContext(context.Background(), path)
}

func OpenWithContext(ctx context.Context, path string) (Log, error) {
	jl := &jsonlLog{
		path:        path,
		projections: make(map[string]func([]HuntEvent) (any, error)),
	}
	jl.RegisterDefaultProjections()
	if err := jl.recoverContext(ctx); err != nil {
		return nil, err
	}
	return jl, nil
}

// Default returns a Log using the configured default path relative to the
// current working directory.
func Default() Log {
	l, err := Open("data/hunt_events.jsonl")
	if err != nil {
		// Default() is a convenience for callers that cannot reasonably handle
		// an open error at construction time. A nil Log would panic on use; an
		// error-returning constructor is preferred for new code.
		log.Printf("huntlog.Default: open failed: %v", err)
		return nil
	}
	return l
}

// jsonlLog is an append-only JSONL implementation of Log.
type jsonlLog struct {
	mu          sync.Mutex
	path        string
	projections map[string]func([]HuntEvent) (any, error)
}

// Append writes event to the JSONL file atomically. Zero/negative sequence
// numbers are auto-assigned from the tail; explicit sequence numbers must be
// monotonic.
func (jl *jsonlLog) Append(ctx context.Context, event HuntEvent) error {
	return jl.AppendBatch(ctx, []HuntEvent{event})
}

// AppendBatch writes events to the JSONL file under one cross-process lock.
func (jl *jsonlLog) AppendBatch(ctx context.Context, events []HuntEvent) error {
	return jl.AppendBatchChecked(ctx, events, nil)
}

// checkedAppendWindowBytes bounds how much of the log tail AppendBatchChecked
// hands to its check function. The check runs while the cross-process lock is
// held, so it must not scale with the size of the historical log.
const checkedAppendWindowBytes = 64 << 20

// AppendBatchChecked appends events like AppendBatch but first runs check under
// the same cross-process lock. check receives only the events in a recent tail
// window of the log (the last checkedAppendWindowBytes bytes, starting at the
// first complete line inside the window), NOT the full history. It is therefore
// suitable for recent-event checks such as idempotency/duplicate detection of
// timestamped retries, not for checks that need the whole log.
func (jl *jsonlLog) AppendBatchChecked(ctx context.Context, events []HuntEvent, check func([]HuntEvent) error) error {
	if jl == nil {
		return fmt.Errorf("huntlog: nil Log")
	}
	if len(events) == 0 {
		return nil
	}

	jl.mu.Lock()
	defer jl.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(jl.path), 0o700); err != nil {
		return fmt.Errorf("huntlog: mkdir: %w", err)
	}
	unlock, err := jl.lockFile(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	// tailSeqLocked also repairs a corrupt final line, so the window read
	// below never sees one.
	lastSeq, err := jl.tailSeqLocked()
	if err != nil {
		return err
	}
	if check != nil {
		window, err := jl.readTailWindowLocked(checkedAppendWindowBytes)
		if err != nil {
			return err
		}
		if err := check(window); err != nil {
			return err
		}
	}

	lines := make([][]byte, 0, len(events))
	for i := range events {
		if events[i].Seq <= 0 {
			events[i].Seq = lastSeq + 1
		} else if events[i].Seq != lastSeq+1 {
			return fmt.Errorf("huntlog: sequence gap or duplicate: last=%d got=%d", lastSeq, events[i].Seq)
		}
		lastSeq = events[i].Seq
		if events[i].TS == "" {
			now := time.Now().UTC()
			events[i].TS = now.Format(time.RFC3339)
			if events[i].Unix <= 0 {
				events[i].Unix = now.Unix()
			}
		}
		line, err := json.Marshal(events[i])
		if err != nil {
			return fmt.Errorf("huntlog: marshal event %d: %w", i, err)
		}
		lines = append(lines, line)
	}

	return jl.appendDirectLocked(lines)
}

// ReadSince returns all events with Seq > seq.
func (jl *jsonlLog) ReadSince(seq int64) ([]HuntEvent, error) {
	return jl.ReadSinceContext(context.Background(), seq)
}

func (jl *jsonlLog) ReadSinceContext(ctx context.Context, seq int64) ([]HuntEvent, error) {
	if jl == nil {
		return nil, fmt.Errorf("huntlog: nil Log")
	}
	jl.mu.Lock()
	defer jl.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(jl.path), 0o700); err != nil {
		return nil, fmt.Errorf("huntlog: mkdir: %w", err)
	}
	unlock, err := jl.lockFile(ctx)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(jl.path)
	if os.IsNotExist(err) {
		unlock()
		return nil, nil
	}
	if err != nil {
		unlock()
		return nil, err
	}
	info, err := f.Stat()
	unlock()
	if err != nil {
		f.Close()
		return nil, err
	}
	defer f.Close()
	size := info.Size()
	start := int64(0)
	if seq > 0 {
		start, err = offsetAfterSeq(f, size, seq)
		if err != nil {
			return nil, err
		}
	}
	all, err := readEvents(io.NewSectionReader(f, start, size-start), jl.path)
	if err != nil {
		return nil, err
	}
	i := sort.Search(len(all), func(i int) bool { return all[i].Seq > seq })
	return all[i:], nil
}

const seqScanChunkBytes = 1 << 20

// offsetAfterSeq returns the byte offset (a line boundary) of the first line
// that may hold an event with Seq > seq, within the first size bytes of f. Seq
// is monotonic, so it scans backward from size in chunks and stops at the
// first parseable line whose Seq <= seq; the cost is proportional to the data
// after that point, not to the file. Unparseable lines are skipped here and
// left for readEvents to classify.
func offsetAfterSeq(f *os.File, size, seq int64) (int64, error) {
	var carry []byte // partial line head of the region already scanned
	pos := size
	for pos > 0 {
		n := int64(seqScanChunkBytes)
		if n > pos {
			n = pos
		}
		base := pos - n
		data := make([]byte, n+int64(len(carry)))
		if _, err := f.ReadAt(data[:n], base); err != nil && err != io.EOF {
			return 0, err
		}
		copy(data[n:], carry)
		carry = nil
		end := len(data)
		for {
			idx := bytes.LastIndexByte(data[:end], '\n')
			if idx < 0 && base > 0 {
				carry = data[:end]
				break
			}
			line := bytes.TrimSpace(data[idx+1 : end])
			if len(line) > 0 {
				var head struct {
					Seq int64 `json:"seq"`
				}
				if json.Unmarshal(line, &head) == nil && head.Seq <= seq {
					off := base + int64(end) + 1
					if off > size {
						off = size
					}
					return off, nil
				}
			}
			if idx < 0 {
				break
			}
			end = idx
		}
		pos = base
	}
	return 0, nil
}

// readTailWindowLocked parses the events in roughly the last maxBytes bytes of
// the log, starting at the first complete line inside the window. The caller
// must hold the log lock.
func (jl *jsonlLog) readTailWindowLocked(maxBytes int64) ([]HuntEvent, error) {
	f, err := os.Open(jl.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("huntlog: open %s: %w", jl.path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size <= maxBytes {
		return readEvents(io.NewSectionReader(f, 0, size), jl.path)
	}
	// Begin one byte early so a window that starts exactly on a line boundary
	// is recognized, then discard through the first newline.
	from := size - maxBytes - 1
	br := bufio.NewReaderSize(io.NewSectionReader(f, from, size-from), 64*1024)
	for {
		_, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF {
				return nil, nil
			}
			return nil, err
		}
		break
	}
	return readEvents(br, jl.path)
}

// Project applies the named projection to the whole log and atomically writes
// the result to targetPath.
func (jl *jsonlLog) Project(name string, targetPath string) error {
	return jl.ProjectContext(context.Background(), name, targetPath)
}

func (jl *jsonlLog) ProjectContext(ctx context.Context, name string, targetPath string) error {
	if jl == nil {
		return fmt.Errorf("huntlog: nil Log")
	}
	fn := jl.projections[name]
	if fn == nil {
		return fmt.Errorf("huntlog: unknown projection %q", name)
	}

	all, err := jl.ReadSinceContext(ctx, 0)
	if err != nil {
		return err
	}

	v, err := fn(all)
	if err != nil {
		return fmt.Errorf("huntlog: projection %q failed: %w", name, err)
	}
	if name == "submitted_surfaces" {
		v = preserveCuratedSubmittedSurfaces(v, targetPath, all)
	}

	return writeJSONAtomic(targetPath, v)
}

// recover rewrites the log with any trailing incomplete line removed. It is
// called once by Open so that normal Append never sees a corrupt tail.
func (jl *jsonlLog) recover() error {
	return jl.recoverContext(context.Background())
}

func (jl *jsonlLog) recoverContext(ctx context.Context) error {
	jl.mu.Lock()
	defer jl.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(jl.path), 0o700); err != nil {
		return fmt.Errorf("huntlog: mkdir: %w", err)
	}
	unlock, err := jl.lockFile(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	_, err = jl.tailSeqLocked()
	return err
}

// tailSeqLocked validates only the final event. The lock serializes this read,
// recovery, and append across processes, so ordinary appends stay bounded by
// the maximum event size rather than the size of the historical log.
func (jl *jsonlLog) tailSeqLocked() (int64, error) {
	f, err := os.OpenFile(jl.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, fmt.Errorf("huntlog: open %s: %w", jl.path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if info.Size() == 0 {
		return 0, nil
	}
	const maxTail = 16*1024*1024 + 2
	start := info.Size() - maxTail
	if start < 0 {
		start = 0
	}
	buf := make([]byte, info.Size()-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return 0, err
	}
	end := len(buf)
	if end > 0 && buf[end-1] == '\n' {
		end--
	}
	dropped := false
	for end > 0 {
		begin := bytes.LastIndexByte(buf[:end], '\n') + 1
		if begin == 0 && start > 0 {
			return 0, fmt.Errorf("huntlog: final event exceeds 16 MiB in %s", jl.path)
		}
		var event HuntEvent
		if err := json.Unmarshal(bytes.TrimSpace(buf[begin:end]), &event); err == nil {
			validEnd := start + int64(end)
			if validEnd < info.Size() && validEnd+1 != info.Size() {
				if err := f.Truncate(validEnd + 1); err != nil {
					return 0, err
				}
				log.Printf("huntlog: dropped corrupt tail line from %s", jl.path)
			}
			return event.Seq, nil
		}
		if begin == 0 {
			if start > 0 {
				return 0, fmt.Errorf("huntlog: final event exceeds 16 MiB in %s", jl.path)
			}
			if dropped {
				return 0, fmt.Errorf("huntlog: multiple corrupt tail lines in %s", jl.path)
			}
			if err := f.Truncate(0); err != nil {
				return 0, err
			}
			return 0, nil
		}
		if dropped {
			return 0, fmt.Errorf("huntlog: multiple corrupt tail lines in %s", jl.path)
		}
		dropped = true
		end = begin - 1
	}
	return 0, nil
}

func (jl *jsonlLog) appendDirectLocked(lines [][]byte) error {
	f, err := os.OpenFile(jl.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], info.Size()-1); err == nil && last[0] != '\n' {
			if _, err := f.Write([]byte{'\n'}); err != nil {
				return err
			}
		}
	}
	bw := bufio.NewWriter(f)
	for _, line := range lines {
		if _, err := bw.Write(line); err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

type corruptTailError struct{ msg string }

func (e *corruptTailError) Error() string { return e.msg }

func isCorruptTailError(err error) bool {
	if err == nil {
		return false
	}
	_, ok := err.(*corruptTailError)
	return ok
}

const huntLogLockTimeout = 10 * time.Second

func (jl *jsonlLog) lockFile(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, huntLogLockTimeout)
		defer func() {
			if ctx.Err() != nil {
				cancel()
			}
		}()
		return jl.lockFileWithContext(ctx, cancel)
	}
	return jl.lockFileWithContext(ctx, func() {})
}

func (jl *jsonlLog) lockFileWithContext(ctx context.Context, cancel context.CancelFunc) (func(), error) {
	lockPath := jl.path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("huntlog: open lock %s: %w", lockPath, err)
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
				cancel()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			_ = f.Close()
			cancel()
			return nil, fmt.Errorf("huntlog: lock %s: %w", lockPath, err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			cancel()
			return nil, fmt.Errorf("huntlog: lock %s: %w", lockPath, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// readAllLocked reads every complete JSON line from the log. An incomplete or
// unparseable final line is dropped and a corruptTailError is returned so the
// caller can rewrite the file.
func (jl *jsonlLog) readAllLocked() ([]HuntEvent, error) {
	f, err := os.Open(jl.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("huntlog: open %s: %w", jl.path, err)
	}
	defer f.Close()
	return readEvents(f, jl.path)
}

func readEvents(r io.Reader, path string) ([]HuntEvent, error) {
	var events []HuntEvent
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	// Only the final line is a recoverable corrupt tail, so an unparseable line
	// is held until we know whether any line (even a blank one) follows it.
	badLine := 0
	var badErr error
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if badErr != nil {
			return nil, fmt.Errorf("huntlog: unparseable line %d in %s: %w", badLine, path, badErr)
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev HuntEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			badLine, badErr = lineNo, err
			continue
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("huntlog: scan %s: %w", path, err)
	}

	if badErr != nil {
		log.Printf("huntlog: dropped corrupt tail line from %s", path)
		return events, &corruptTailError{"dropped corrupt tail"}
	}
	return events, nil
}

// writeJSONAtomic writes value to path via shared.SecureWriteFile, which uses
// temp+rename for existing files and O_EXCL for new files, with 0700 dirs and
// 0600 files.
func writeJSONAtomic(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("huntlog: marshal %s: %w", path, err)
	}
	if err := shared.SecureWriteFile(path, append(raw, '\n')); err != nil {
		return fmt.Errorf("huntlog: write %s: %w", path, err)
	}
	return nil
}
