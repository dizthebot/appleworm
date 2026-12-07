package reanalysisrunner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultCacheDir = ".cache/appleworm-re"

// cachedResult wraps AnalysisResult with metadata used for invalidation.
type cachedResult struct {
	Result          AnalysisResult `json:"result"`
	BinaryPath      string         `json:"binary_path"`
	Build           string         `json:"build"`
	FileSize        int64          `json:"file_size"`
	FileModTime     int64          `json:"file_mod_time"`
	FunctionSymbol  string         `json:"function_symbol"`
	FunctionAddress string         `json:"function_address"`
}

// cacheKey returns a deterministic, filesystem-safe key for a request.
func cacheKey(req AnalysisRequest) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", req.BinaryPath, req.FunctionSymbol, req.FunctionAddress, req.Build)
	return hex.EncodeToString(h.Sum(nil))
}

// cacheDir returns the directory used for cached results.
func cacheDir(base string) string {
	if strings.TrimSpace(base) == "" {
		return defaultCacheDir
	}
	return base
}

// cachePath returns the file path for a cached result.
func cachePath(base, build, key string) string {
	dir := cacheDir(base)
	if strings.TrimSpace(build) == "" {
		build = "unknown"
	}
	return filepath.Join(dir, build, key[:2], key+".json")
}

// readCache returns a cached result if it exists and the underlying binary has
// not changed since the cache entry was written.
func readCache(base string, req AnalysisRequest) (AnalysisResult, bool) {
	path := cachePath(base, req.Build, cacheKey(req))
	data, err := os.ReadFile(path)
	if err != nil {
		return AnalysisResult{}, false
	}
	var cached cachedResult
	if err := json.Unmarshal(data, &cached); err != nil {
		return AnalysisResult{}, false
	}
	fi, err := os.Stat(req.BinaryPath)
	if err != nil {
		return AnalysisResult{}, false
	}
	if fi.Size() != cached.FileSize || fi.ModTime().Unix() != cached.FileModTime {
		return AnalysisResult{}, false
	}
	cached.Result.Cached = true
	return cached.Result, true
}

// writeCache persists a result and the current binary metadata.
func writeCache(base string, req AnalysisRequest, res AnalysisResult) error {
	fi, err := os.Stat(req.BinaryPath)
	if err != nil {
		return err
	}
	path := cachePath(base, req.Build, cacheKey(req))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	cached := cachedResult{
		Result:          res,
		BinaryPath:      req.BinaryPath,
		Build:           req.Build,
		FileSize:        fi.Size(),
		FileModTime:     fi.ModTime().Unix(),
		FunctionSymbol:  req.FunctionSymbol,
		FunctionAddress: req.FunctionAddress,
	}
	cached.Result.Cached = false
	data, err := json.MarshalIndent(cached, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
