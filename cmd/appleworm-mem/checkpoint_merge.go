package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

func cmdCheckpointMerge(args []string) {
	fs := flag.NewFlagSet("checkpoint-merge", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "checkpoint-merge: %v\n", err)
		os.Exit(2)
	}
	paths := fs.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "checkpoint-merge: at least one checkpoint path is required")
		os.Exit(2)
	}
	if err := checkpointMergeFiles(paths); err != nil {
		fmt.Fprintf(os.Stderr, "checkpoint-merge: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("checkpoint-merge: merged %d file(s)\n", len(paths))
}

func checkpointMergeFiles(paths []string) error {
	for _, path := range paths {
		ours, err := checkpointReadGitStage(path, 2)
		if err != nil {
			return err
		}
		theirs, err := checkpointReadGitStage(path, 3)
		if err != nil {
			return err
		}
		merged, err := checkpointMergeMaps(path, ours, theirs)
		if err != nil {
			return err
		}
		data, err := json.Marshal(merged)
		if err != nil {
			return fmt.Errorf("%s: marshal merged checkpoint: %w", path, err)
		}
		data = append(data, '\n')
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return fmt.Errorf("%s: write merged checkpoint: %w", path, err)
		}
	}
	return nil
}

func checkpointReadGitStage(path string, stage int) (map[string]json.RawMessage, error) {
	ref := fmt.Sprintf(":%d:%s", stage, path)
	out, err := exec.Command("git", "show", ref).Output()
	if err != nil {
		return nil, fmt.Errorf("%s: read git stage %d: %w", path, stage, err)
	}
	var rows map[string]json.RawMessage
	if err := decodeCheckpointJSON(out, &rows); err != nil {
		return nil, fmt.Errorf("%s: stage %d is not a keyed JSON object: %w", path, stage, err)
	}
	if rows == nil {
		return nil, fmt.Errorf("%s: stage %d is not a keyed JSON object", path, stage)
	}
	return rows, nil
}

func checkpointMergeMaps(path string, ours, theirs map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	merged := make(map[string]json.RawMessage, len(ours)+len(theirs))
	for key, value := range ours {
		merged[key] = append(json.RawMessage(nil), value...)
	}
	keys := make([]string, 0, len(theirs))
	for key := range theirs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		incoming := theirs[key]
		current, exists := merged[key]
		if !exists {
			merged[key] = append(json.RawMessage(nil), incoming...)
			continue
		}
		equal, err := checkpointRowsEqual(current, incoming)
		if err != nil {
			return nil, fmt.Errorf("%s:%s: compare rows: %w", path, key, err)
		}
		if equal {
			continue
		}
		currentLast, currentOK := checkpointLastUnix(current)
		incomingLast, incomingOK := checkpointLastUnix(incoming)
		if !currentOK || !incomingOK {
			return nil, fmt.Errorf("%s:%s: checkpoint row lacks last_unix ordering evidence", path, key)
		}
		if incomingLast > currentLast {
			merged[key] = append(json.RawMessage(nil), incoming...)
		}
	}
	return merged, nil
}

func checkpointRowsEqual(a, b json.RawMessage) (bool, error) {
	if bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b)) {
		return true, nil
	}
	var left any
	var right any
	if err := decodeCheckpointJSON(a, &left); err != nil {
		return false, err
	}
	if err := decodeCheckpointJSON(b, &right); err != nil {
		return false, err
	}
	return reflect.DeepEqual(left, right), nil
}

func checkpointLastUnix(raw json.RawMessage) (float64, bool) {
	var row map[string]any
	if err := decodeCheckpointJSON(raw, &row); err != nil || row == nil {
		return 0, false
	}
	value, ok := row["last_unix"]
	if !ok {
		return 0, false
	}
	switch v := value.(type) {
	case json.Number:
		n, err := v.Float64()
		return n, err == nil
	case float64:
		return v, true
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func decodeCheckpointJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON data")
		}
		return err
	}
	if dec.More() {
		return errors.New("trailing JSON data")
	}
	return nil
}
