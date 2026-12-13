package huntlog

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// writeSyntheticLog writes n events with seq 1..n and a padded payload, plus
// optional raw trailing bytes, and returns the path.
func writeSyntheticLog(t *testing.T, n, pad int, trailer string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	f, err := os.Create(path)
	require.NoError(t, err)
	bw := bufio.NewWriterSize(f, 1<<20)
	filler := strings.Repeat("x", pad)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(bw, "{\"seq\":%d,\"ts\":\"t\",\"unix\":1,\"type\":\"cue/queued\",\"payload\":{\"i\":%d,\"pad\":\"%s\"}}\n", i, i, filler)
	}
	bw.WriteString(trailer)
	require.NoError(t, bw.Flush())
	require.NoError(t, f.Close())
	return path
}

// referenceReadSince is the previous full-parse implementation.
func referenceReadSince(t *testing.T, path string, seq int64) []HuntEvent {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var all []HuntEvent
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev HuntEvent
		require.NoError(t, json.Unmarshal([]byte(line), &ev))
		all = append(all, ev)
	}
	var out []HuntEvent
	for _, ev := range all {
		if ev.Seq > seq {
			out = append(out, ev)
		}
	}
	return out
}

func TestReadSinceIncrementalMatchesFullParse(t *testing.T) {
	// ~3 MiB so the backward scan crosses several 1 MiB chunks; large padding
	// variance exercises lines straddling chunk boundaries.
	for _, trailer := range []string{"", "\n"} {
		path := writeSyntheticLog(t, 3000, 1000, trailer)
		l, err := Open(path)
		require.NoError(t, err)
		for _, seq := range []int64{0, 1, 2, 17, 1500, 2999, 3000, 3001, 99999, -5} {
			got, err := l.ReadSince(seq)
			require.NoError(t, err, "seq=%d", seq)
			want := referenceReadSince(t, path, seq)
			require.Equal(t, len(want), len(got), "seq=%d", seq)
			for i := range want {
				require.Equal(t, want[i].Seq, got[i].Seq)
				require.JSONEq(t, string(want[i].Payload), string(got[i].Payload))
			}
		}
	}
}

func TestReadSinceIncrementalCorruptFinalLine(t *testing.T) {
	path := writeSyntheticLog(t, 50, 10, "")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteString("{\"seq\":51,\"ty")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	jl := &jsonlLog{path: path}
	for _, seq := range []int64{0, 10, 50} {
		_, err := jl.ReadSinceContext(context.Background(), seq)
		require.Error(t, err, "seq=%d", seq)
		require.True(t, isCorruptTailError(err), "seq=%d err=%v", seq, err)
	}
}

func TestReadEventsCorruptLineSemantics(t *testing.T) {
	good := `{"seq":1,"type":"a"}`
	// Unparseable final line: recoverable.
	evs, err := readEvents(strings.NewReader(good+"\n{broken"), "p")
	require.True(t, isCorruptTailError(err))
	require.Len(t, evs, 1)
	// Unparseable non-final line: hard error.
	_, err = readEvents(strings.NewReader("{broken\n"+good+"\n"), "p")
	require.ErrorContains(t, err, "unparseable line 1")
	require.False(t, isCorruptTailError(err))
	// A blank line after the bad line makes it non-final (as before).
	_, err = readEvents(strings.NewReader(good+"\n{broken\n\n"), "p")
	require.ErrorContains(t, err, "unparseable line 2")
	// Blank lines and CRLF are tolerated.
	evs, err = readEvents(strings.NewReader("\n"+good+"\r\n\n"), "p")
	require.NoError(t, err)
	require.Len(t, evs, 1)
}

func TestReadTailWindowStartsAtCompleteLine(t *testing.T) {
	path := writeSyntheticLog(t, 200, 100, "")
	jl := &jsonlLog{path: path}
	info, err := os.Stat(path)
	require.NoError(t, err)
	for _, window := range []int64{1, 50, 500, 3000, info.Size() - 1, info.Size(), info.Size() + 10} {
		evs, err := jl.readTailWindowLocked(window)
		require.NoError(t, err, "window=%d", window)
		if window >= info.Size() {
			require.Len(t, evs, 200)
			continue
		}
		for i := 1; i < len(evs); i++ {
			require.Equal(t, evs[i-1].Seq+1, evs[i].Seq)
		}
		if len(evs) > 0 {
			require.Equal(t, int64(200), evs[len(evs)-1].Seq)
		}
		// Window contract: never more than the bytes inside the window.
		require.LessOrEqual(t, int64(len(evs)), window/100+1)
	}
	// Window starting exactly on a line boundary keeps that line; one byte
	// less drops it.
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	three := int64(len(lines[197]) + len(lines[198]) + len(lines[199]) + 3)
	evs, err := jl.readTailWindowLocked(three)
	require.NoError(t, err)
	require.Len(t, evs, 3)
	evs, err = jl.readTailWindowLocked(three - 1)
	require.NoError(t, err)
	require.Len(t, evs, 2)
}

func TestAppendBatchCheckedSeesOnlyWindowAndAssignsSeq(t *testing.T) {
	// Larger than checkedAppendWindowBytes: ~90 MiB.
	path := writeSyntheticLog(t, 90, 1<<20, "")
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Greater(t, info.Size(), int64(checkedAppendWindowBytes))
	l, err := Open(path)
	require.NoError(t, err)
	checked := l.(interface {
		AppendBatchChecked(context.Context, []HuntEvent, func([]HuntEvent) error) error
	})
	var seen []HuntEvent
	start := time.Now()
	err = checked.AppendBatchChecked(context.Background(), []HuntEvent{{Type: string(CueQueued)}, {Type: string(CueQueued)}}, func(events []HuntEvent) error {
		seen = events
		return nil
	})
	require.NoError(t, err)
	t.Logf("checked append over %d MiB log took %s", info.Size()>>20, time.Since(start))
	require.NotEmpty(t, seen)
	require.Less(t, len(seen), 90, "check must see only the recent window")
	require.Equal(t, int64(90), seen[len(seen)-1].Seq)
	require.Equal(t, seen[0].Seq+int64(len(seen))-1, int64(90))
	evs, err := l.ReadSince(89)
	require.NoError(t, err)
	require.Len(t, evs, 3)
	require.Equal(t, int64(91), evs[1].Seq)
	require.Equal(t, int64(92), evs[2].Seq)
}

func TestAppendBatchCheckedRepairsCorruptTail(t *testing.T) {
	path := writeSyntheticLog(t, 5, 10, "")
	l, err := Open(path)
	require.NoError(t, err)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteString("{\"seq\":6,\"ty")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	checked := l.(interface {
		AppendBatchChecked(context.Context, []HuntEvent, func([]HuntEvent) error) error
	})
	require.NoError(t, checked.AppendBatchChecked(context.Background(), []HuntEvent{{Type: string(CueQueued)}}, func(events []HuntEvent) error {
		require.Len(t, events, 5)
		return nil
	}))
	evs, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, evs, 6)
	require.Equal(t, int64(6), evs[5].Seq)
}
