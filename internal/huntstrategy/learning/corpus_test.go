package learning

import (
	"bytes"
	"testing"
)

func TestPromoteAndLoad(t *testing.T) {
	SetDataRoot(t.TempDir())
	in := []byte("crasher-bytes-1")
	added, err := PromoteCrasher("exr", in, "novel crash")
	if err != nil || !added {
		t.Fatalf("promote added=%v err=%v want true/nil", added, err)
	}
	added2, _ := PromoteCrasher("exr", in, "")
	if added2 {
		t.Fatalf("duplicate was re-added")
	}
	if CorpusStats("exr") != 1 {
		t.Fatalf("stats=%d want 1", CorpusStats("exr"))
	}
	seeds := LoadSeeds("exr")
	if len(seeds) != 1 || !bytes.Equal(seeds[0], in) {
		t.Fatalf("loaded %d seeds, content mismatch", len(seeds))
	}
}

func TestObserveTiesLedgerAndStrategy(t *testing.T) {
	SetDataRoot(t.TempDir())
	// A novel crash needs a persisted distinct-victim .ips to clear the Gate-0 artifact check (else it is downgraded).
	Observe(AttemptResult{Surface: "fuzz:usd", Strategy: "facecount", Outcome: "crashed", Novel: true, FAR: "0x12340000", Evidence: writeCrashIPS(t)})
	if tr := RewardTrend(0); tr.NovelCrashes != 1 {
		t.Fatalf("ledger novel=%d want 1", tr.NovelCrashes)
	}
	r := RankStrategies("fuzz:usd")
	if len(r) != 1 || r[0].MeanReward != RewardNovelCrash {
		t.Fatalf("strategy not updated by Observe: %+v", r)
	}
}
