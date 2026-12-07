package learning

import (
	"bytes"
	"io"
	"os"
)

// readRecentJSONLLines returns the newest non-empty JSONL rows in file order without
// scanning the full append-only ledger. It is intended for recent-window prompt and
// health summaries; callers that need a full audit should keep using their full readers.
func readRecentJSONLLines(path string, limit int) [][]byte {
	if limit <= 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return nil
	}

	const chunkSize int64 = 64 * 1024
	pos := st.Size()
	pending := []byte{}
	newest := make([][]byte, 0, limit)
	for pos > 0 && len(newest) < limit {
		n64 := chunkSize
		if pos < n64 {
			n64 = pos
		}
		pos -= n64
		buf := make([]byte, n64)
		n, err := f.ReadAt(buf, pos)
		if err != nil && err != io.EOF {
			return nil
		}
		data := append(buf[:n], pending...)
		parts := bytes.Split(data, []byte{'\n'})
		if pos > 0 {
			pending = append(pending[:0], parts[0]...)
			parts = parts[1:]
		}

		for i := len(parts) - 1; i >= 0 && len(newest) < limit; i-- {
			line := bytes.TrimSpace(parts[i])
			if len(line) == 0 {
				continue
			}
			cp := make([]byte, len(line))
			copy(cp, line)
			newest = append(newest, cp)
		}
	}
	for i, j := 0, len(newest)-1; i < j; i, j = i+1, j-1 {
		newest[i], newest[j] = newest[j], newest[i]
	}
	return newest
}

func recentJSONLScanLimit(limit int) int {
	if limit <= 0 {
		return limit
	}
	extra := 16
	if n := limit / 10; n > extra {
		extra = n
	}
	return limit + extra
}
