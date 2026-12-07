package lightwalletdfuzz

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zcash/lightwalletd/common"
	"github.com/zcash/lightwalletd/parser"
	"github.com/zcash/lightwalletd/walletrpc"
)

var (
	v7Execs             atomic.Uint64
	v7TxParsed          atomic.Uint64
	v7TxWithPQ          atomic.Uint64
	v7TxWithLegacy      atomic.Uint64
	v7TxRejected        atomic.Uint64
	v7BlockParsed       atomic.Uint64
	v7BlockRejectedNoCB atomic.Uint64
	v7FilterStrippedPQ  atomic.Uint64
	v7FilterKeptPQ      atomic.Uint64
)

func loadByteSeeds(tb testing.TB, dir string) [][]byte {
	tb.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatalf("read seed corpus %s: %v", dir, err)
	}
	var out [][]byte
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			tb.Fatalf("read seed %s: %v", e.Name(), err)
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		tb.Fatalf("no seed files found in %s", dir)
	}
	return out
}

func minimalBlockHeader() []byte {
	hdr := make([]byte, 140)
	binary.LittleEndian.PutUint32(hdr[0:4], 4) // block version 4
	// CompactSize solution len = 0
	return append(hdr, 0x00)
}

var nonPQPoolFilters = [][]walletrpc.PoolType{
	nil,
	{walletrpc.PoolType_SAPLING, walletrpc.PoolType_ORCHARD, walletrpc.PoolType_IRONWOOD},
	{walletrpc.PoolType_TRANSPARENT},
	{walletrpc.PoolType_TRANSPARENT, walletrpc.PoolType_SAPLING, walletrpc.PoolType_ORCHARD, walletrpc.PoolType_IRONWOOD},
	{walletrpc.PoolType_ORCHARD},
	{walletrpc.PoolType_IRONWOOD},
}

func checkV7TxInvariants(t *testing.T, raw []byte) {
	t.Helper()
	v7Execs.Add(1)

	// 1. Parse raw bytes as a transaction: must never panic or OOM.
	tx := parser.NewTransaction()
	rest, err := tx.ParseFromSlice(raw)
	if err == nil {
		v7TxParsed.Add(1)
		if len(rest) > len(raw) {
			t.Fatalf("ParseFromSlice returned rest longer than input: %d > %d", len(rest), len(raw))
		}
		consumed := len(raw) - len(rest)
		if !bytes.Equal(tx.Bytes(), raw[:consumed]) {
			t.Fatalf("tx.Bytes() (len %d) does not match consumed prefix (len %d)", len(tx.Bytes()), consumed)
		}

		// 2. ToCompact invariants (block non-coinbase, mempool, and coinbase).
		ctxBlock := tx.ToCompact(1, false)
		ctxMempool := tx.ToCompact(0, false)
		ctxCoinbase := tx.ToCompact(0, true)

		if len(ctxCoinbase.Vin) != 0 {
			t.Fatalf("coinbase ToCompact retained %d legacy inputs", len(ctxCoinbase.Vin))
		}
		// F4.1: mempool ToCompact (index=0, coinbase=false) must preserve legacy inputs.
		if len(ctxMempool.Vin) != len(ctxBlock.Vin) {
			t.Fatalf("mempool ToCompact legacy Vin mismatch: mempool=%d block=%d", len(ctxMempool.Vin), len(ctxBlock.Vin))
		}
		if len(ctxBlock.Vin) > 0 || len(ctxBlock.Vout) > 0 {
			v7TxWithLegacy.Add(1)
		}

		hasPQ := len(ctxBlock.PqVin) > 0 || len(ctxBlock.PqVout) > 0
		if hasPQ {
			v7TxWithPQ.Add(1)
		}
		// Check PQ output outpoint numbering: n_legacy_vout + j, and 32-byte commitment.
		legacyOutCount := uint32(len(ctxBlock.Vout))
		for j, pqOut := range ctxBlock.PqVout {
			wantIdx := legacyOutCount + uint32(j)
			if pqOut.Index != wantIdx {
				t.Fatalf("PqVout[%d].Index = %d, want %d (legacy=%d + j=%d)", j, pqOut.Index, wantIdx, legacyOutCount, j)
			}
			if len(pqOut.Commitment) != 32 {
				t.Fatalf("PqVout[%d].Commitment length = %d, want 32", j, len(pqOut.Commitment))
			}
		}

		// 3. Opt-in PQ compact-block filtering: NO PQ fields unless PoolType_PQ_TRANSPARENT is requested!
		for _, pools := range nonPQPoolFilters {
			ftx := common.FilterTxPool(ctxBlock, pools)
			if ftx != nil {
				if len(ftx.PqVin) != 0 || len(ftx.PqVout) != 0 {
					t.Fatalf("FilterTxPool(%v) leaked PQ fields: PqVin=%d PqVout=%d", pools, len(ftx.PqVin), len(ftx.PqVout))
				}
			}
			if hasPQ {
				v7FilterStrippedPQ.Add(1)
			}
		}
		// When PQ_TRANSPARENT IS requested alone, PQ fields must be preserved and legacy/shielded omitted.
		pqOnly := common.FilterTxPool(ctxBlock, []walletrpc.PoolType{walletrpc.PoolType_PQ_TRANSPARENT})
		if hasPQ {
			v7FilterKeptPQ.Add(1)
			if pqOnly == nil {
				t.Fatalf("FilterTxPool([PQ_TRANSPARENT]) returned nil for tx with PqVin=%d PqVout=%d",
					len(ctxBlock.PqVin), len(ctxBlock.PqVout))
			}
			if len(pqOnly.PqVin) != len(ctxBlock.PqVin) || len(pqOnly.PqVout) != len(ctxBlock.PqVout) {
				t.Fatalf("FilterTxPool([PQ_TRANSPARENT]) altered PQ counts: got (%d,%d), want (%d,%d)",
					len(pqOnly.PqVin), len(pqOnly.PqVout), len(ctxBlock.PqVin), len(ctxBlock.PqVout))
			}
			if len(pqOnly.Vin) != 0 || len(pqOnly.Vout) != 0 ||
				len(pqOnly.Spends) != 0 || len(pqOnly.Outputs) != 0 ||
				len(pqOnly.Actions) != 0 || len(pqOnly.IronwoodActions) != 0 {
				t.Fatalf("FilterTxPool([PQ_TRANSPARENT]) leaked non-PQ fields")
			}
		} else if pqOnly != nil {
			t.Fatalf("FilterTxPool([PQ_TRANSPARENT]) returned non-nil for tx with zero PQ fields")
		}

		// 4. F4.3: Wrap tx as first tx of a minimal block to exercise coinbase bundle gate without panicking.
		if consumed <= 1<<20 {
			blkBytes := append(minimalBlockHeader(), 0x01)
			blkBytes = append(blkBytes, tx.Bytes()...)
			blk := parser.NewBlock()
			_, blkErr := blk.ParseFromSlice(blkBytes)
			if blkErr == nil {
				v7BlockParsed.Add(1)
				_ = blk.GetHeight()
				cb := blk.ToCompact()
				if len(cb.Vtx) != 1 || len(cb.Vtx[0].Vin) != 0 {
					t.Fatalf("block ToCompact coinbase invariant violated")
				}
			} else if strings.Contains(blkErr.Error(), "v7 coinbase has no coinbase bundle") {
				v7BlockRejectedNoCB.Add(1)
			}
		}
	} else {
		v7TxRejected.Add(1)
	}

	// 5. Direct raw block parsing path: must never panic or OOM on arbitrary bytes.
	rawBlk := parser.NewBlock()
	if _, bErr := rawBlk.ParseFromSlice(raw); bErr == nil {
		v7BlockParsed.Add(1)
		_ = rawBlk.GetHeight()
		_ = rawBlk.ToCompact()
	}
}

// FuzzV7TxParse is FUZZ-018 (target 24): native Go fuzzer for lightwalletd/parser v7 tx & PQ compact filtering.
func FuzzV7TxParse(f *testing.F) {
	corpusDir := filepath.Join("seed-corpora", "FuzzV7TxParse")
	for _, seed := range loadByteSeeds(f, corpusDir) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkV7TxInvariants(t, raw)
	})
}

// TestV7TxReachabilityAndCodexCompat checks reachability across the seed corpus and
// records the exact compatibility behavior on codex/single-key-v7*.bin vs lightwalletd@ec48c79.
func TestV7TxReachabilityAndCodexCompat(t *testing.T) {
	corpusDir := filepath.Join("seed-corpora", "FuzzV7TxParse")
	seeds := loadByteSeeds(t, corpusDir)
	for _, s := range seeds {
		checkV7TxInvariants(t, s)
	}
	t.Logf("corpus reachability: seeds=%d execs=%d tx_parsed=%d tx_with_pq=%d tx_with_legacy=%d tx_rejected=%d block_parsed=%d block_rejected_no_cb=%d filter_stripped_pq=%d filter_kept_pq=%d",
		len(seeds), v7Execs.Load(), v7TxParsed.Load(), v7TxWithPQ.Load(), v7TxWithLegacy.Load(),
		v7TxRejected.Load(), v7BlockParsed.Load(), v7BlockRejectedNoCB.Load(),
		v7FilterStrippedPQ.Load(), v7FilterKeptPQ.Load())
	if v7TxParsed.Load() == 0 || v7TxWithPQ.Load() == 0 || v7BlockRejectedNoCB.Load() == 0 || v7FilterStrippedPQ.Load() == 0 {
		t.Fatalf("insufficient v7 reachability: parsed=%d pq=%d no_cb=%d stripped=%d",
			v7TxParsed.Load(), v7TxWithPQ.Load(), v7BlockRejectedNoCB.Load(), v7FilterStrippedPQ.Load())
	}

	// Check codex/single-key-v7*.bin explicitly and record diagnostic compatibility artifact:
	// lightwalletd@ec48c79 implements zip248-pre765 (expects 4-byte nLockTime in header before nExpiryHeight)
	// whereas Common@70148e5a / codex/single-key-v7*.bin use post-PR#765 layout (nLockTime in transparent bundle).
	type codexCase struct {
		File          string `json:"file"`
		TotalBytes    int    `json:"total_bytes"`
		ConsumedBytes int    `json:"consumed_bytes"`
		Remaining     int    `json:"remaining_bytes"`
		PqVin         int    `json:"compact_pq_vin"`
		PqVout        int    `json:"compact_pq_vout"`
		Result        string `json:"go_lightwalletd_ec48c79_result"`
	}
	var results []codexCase
	var anyDrift bool
	for _, name := range []string{"single-key-v7.bin", "single-key-v7-testnet.bin", "single-key-v7-regtest.bin"} {
		b, err := os.ReadFile(filepath.Join(corpusDir, name))
		if err != nil {
			t.Fatalf("missing required codex seed %s: %v", name, err)
		}
		tx := parser.NewTransaction()
		rest, pErr := tx.ParseFromSlice(b)
		var cc codexCase
		cc.File = name
		cc.TotalBytes = len(b)
		if pErr != nil {
			cc.Result = "Err(" + pErr.Error() + ")"
			anyDrift = true
		} else {
			cc.ConsumedBytes = len(b) - len(rest)
			cc.Remaining = len(rest)
			ctx := tx.ToCompact(1, false)
			cc.PqVin = len(ctx.PqVin)
			cc.PqVout = len(ctx.PqVout)
			if len(rest) != 0 || cc.PqVin != 1 || cc.PqVout != 1 {
				cc.Result = "MisparsedTruncated(consumed_only_23_bytes_as_empty_v7_tx_due_to_header_nLockTime_drift)"
				anyDrift = true
			} else {
				cc.Result = "Ok(full_parse)"
			}
		}
		results = append(results, cc)
	}
	if anyDrift {
		artDir := filepath.Join("..", "..", "reproducers", "lightwalletd")
		_ = os.MkdirAll(artDir, 0o755)
		doc := map[string]any{
			"target":      "FuzzV7TxParse",
			"go_pin":      "lightwalletd.pq@ec48c79055",
			"fixture_pin": "codex/single-key-v7*.bin (Common@70148e5a / post-PR#765 v7 layout: 1 PQ input + 1 PQ output)",
			"root_cause":  "lightwalletd.pq@ec48c79 implements zip248-pre765 (skips 4-byte nLockTime + 4-byte nExpiryHeight in v7 header); Common@70148e5a moved nLockTime into the transparent bundle, so the parser skips into mValuePoolDeltas and misreads the high zero bytes of delta=10 as 0 deltas, 0 effect bundles, 0 auth bundles (consuming 23/7969 bytes with 0 PQ fields and 7946 trailing bytes)",
			"cases":       results,
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		_ = os.WriteFile(filepath.Join(artDir, "codex_v7_wire_layout_drift.json"), append(b, '\n'), 0o644)
		t.Logf("recorded confirmed stale-branch wire-layout drift on codex/single-key-v7*.bin: %+v", results)
	}
}

// TestV7TxCodexSingleKeySpendStrict asserts that lightwalletd/parser fully parses
// codex/single-key-v7*.bin (consuming all 7,969 bytes and extracting 1 PQ input + 1 PQ output).
// Fails on stale ec48c79 due to zip248-pre765 header layout drift (never swallows errors).
func TestV7TxCodexSingleKeySpendStrict(t *testing.T) {
	corpusDir := filepath.Join("seed-corpora", "FuzzV7TxParse")
	for _, name := range []string{"single-key-v7.bin", "single-key-v7-testnet.bin", "single-key-v7-regtest.bin"} {
		b, err := os.ReadFile(filepath.Join(corpusDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		tx := parser.NewTransaction()
		rest, err := tx.ParseFromSlice(b)
		if err != nil {
			t.Fatalf("%s: ParseFromSlice error: %v", name, err)
		}
		ctx := tx.ToCompact(1, false)
		if len(rest) != 0 || len(ctx.PqVin) != 1 || len(ctx.PqVout) != 1 {
			t.Fatalf("%s: wire-layout drift on lightwalletd@ec48c79: consumed=%d/%d remaining=%d PqVin=%d PqVout=%d (want consumed=7969 remaining=0 PqVin=1 PqVout=1)",
				name, len(b)-len(rest), len(b), len(rest), len(ctx.PqVin), len(ctx.PqVout))
		}
	}
}
