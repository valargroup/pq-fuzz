package lightwalletdfuzz

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zcash/lightwalletd/pqaddress"
)

var (
	pqAddrExecs           atomic.Uint64
	pqAddrAccepted        atomic.Uint64
	pqAddrRejected        atomic.Uint64
	pqAddrMetadataStripped atomic.Uint64
	pqAddrWrongNetHits    atomic.Uint64
	pqAddrStructuredHits  atomic.Uint64
)

var allHRPs = []string{pqaddress.HRPMainnet, pqaddress.HRPTestnet, pqaddress.HRPRegtest}

func loadStringSeeds(tb testing.TB, dir string) []string {
	tb.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatalf("read seed corpus %s: %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			tb.Fatalf("read seed %s: %v", e.Name(), err)
		}
		out = append(out, string(b))
	}
	if len(out) == 0 {
		tb.Fatalf("no seed files found in %s", dir)
	}
	return out
}

func checkPqAddressInvariants(t *testing.T, s string) {
	t.Helper()
	pqAddrExecs.Add(1)

	hrp, lock, err := pqaddress.Decode(s)
	if err == nil {
		pqAddrAccepted.Add(1)
		if len(s) > pqaddress.MaxLen {
			t.Fatalf("Decode accepted over-length string (%d > %d): %q", len(s), pqaddress.MaxLen, s)
		}
		if hrp != pqaddress.HRPMainnet && hrp != pqaddress.HRPTestnet && hrp != pqaddress.HRPRegtest {
			t.Fatalf("Decode returned unexpected HRP %q for %q", hrp, s)
		}
		if !lock.Defined() {
			t.Fatalf("Decode returned undefined lock %+v for %q", lock, s)
		}
		// Mixed case must never be accepted.
		lower := strings.ToLower(s)
		upper := strings.ToUpper(s)
		if s != lower && s != upper {
			t.Fatalf("Decode accepted mixed-case address %q", s)
		}
		// Uppercase and lowercase forms must decode identically.
		for _, variant := range []string{lower, upper} {
			vHRP, vLock, vErr := pqaddress.Decode(variant)
			if vErr != nil || vHRP != hrp || vLock != lock {
				t.Fatalf("case-variant Decode(%q) = (%q, %+v, %v), want (%q, %+v, nil)",
					variant, vHRP, vLock, vErr, hrp, lock)
			}
		}
		// Parse must accept matching HRP and return *WrongNetworkError on other HRPs.
		gotLock, pErr := pqaddress.Parse(s, hrp)
		if pErr != nil || gotLock != lock {
			t.Fatalf("Parse(%q, %q) = (%+v, %v), want (%+v, nil)", s, hrp, gotLock, pErr, lock)
		}
		for _, other := range allHRPs {
			if other == hrp {
				continue
			}
			_, wErr := pqaddress.Parse(s, other)
			var wrong *pqaddress.WrongNetworkError
			if !errors.As(wErr, &wrong) || wrong.HRP != hrp || wrong.Want != other {
				t.Fatalf("Parse(%q, %q) = %v, want *WrongNetworkError{HRP:%q, Want:%q}",
					s, other, wErr, hrp, other)
			}
			pqAddrWrongNetHits.Add(1)
		}
		// Canonical round-trip: Encode(hrp, lock) -> Decode -> Encode is exact identity.
		canon := pqaddress.Encode(hrp, lock)
		if canon != strings.ToLower(canon) {
			t.Fatalf("Encode(%q, %+v) not lowercase: %q", hrp, lock, canon)
		}
		if len(canon) > pqaddress.MaxLen {
			t.Fatalf("canonical encoding exceeds MaxLen: %d", len(canon))
		}
		if canon != lower {
			pqAddrMetadataStripped.Add(1)
		}
		cHRP, cLock, cErr := pqaddress.Decode(canon)
		if cErr != nil || cHRP != hrp || cLock != lock {
			t.Fatalf("canonical round-trip Decode(%q) = (%q, %+v, %v), want (%q, %+v, nil)",
				canon, cHRP, cLock, cErr, hrp, lock)
		}
		if canon2 := pqaddress.Encode(cHRP, cLock); canon2 != canon {
			t.Fatalf("Encode not idempotent: %q != %q", canon2, canon)
		}
	} else {
		pqAddrRejected.Add(1)
		if !errors.Is(err, pqaddress.ErrInvalid) {
			t.Fatalf("Decode(%q) error %v does not wrap ErrInvalid", s, err)
		}
		for _, h := range allHRPs {
			_, pErr := pqaddress.Parse(s, h)
			if !errors.Is(pErr, pqaddress.ErrInvalid) {
				t.Fatalf("Parse(%q, %q) = %v, want ErrInvalid", s, h, pErr)
			}
		}
	}

	// Structured lock round-trip path: derive a valid 32-byte commitment from fuzz bytes
	// so every sufficiently long input also tests Encode -> Decode -> tamper rejection.
	raw := []byte(s)
	if len(raw) >= 33 {
		pqAddrStructuredHits.Add(1)
		hrpSel := allHRPs[int(raw[0])%len(allHRPs)]
		var lock pqaddress.Lock
		lock.Format = 0
		lock.Scheme = 1
		copy(lock.Commitment[:], raw[1:33])
		enc := pqaddress.Encode(hrpSel, lock)
		gotHRP, gotLock, decErr := pqaddress.Decode(enc)
		if decErr != nil || gotHRP != hrpSel || gotLock != lock {
			t.Fatalf("structured round-trip failed: Encode(%q, %+v)=%q -> (%q, %+v, %v)",
				hrpSel, lock, enc, gotHRP, gotLock, decErr)
		}
		// Single-character tamper in payload/checksum must always be rejected.
		pos := len(hrpSel) + 1 + (int(raw[0]) % (len(enc) - len(hrpSel) - 1))
		tampered := []byte(enc)
		if tampered[pos] == 'q' {
			tampered[pos] = 'p'
		} else {
			tampered[pos] = 'q'
		}
		if _, _, tErr := pqaddress.Decode(string(tampered)); !errors.Is(tErr, pqaddress.ErrInvalid) {
			t.Fatalf("single-char tampered address %q accepted (err=%v)", string(tampered), tErr)
		}
	}
}

// FuzzPqAddressParse is FUZZ-018 (target 23): native Go fuzzer for lightwalletd/pqaddress.
func FuzzPqAddressParse(f *testing.F) {
	corpusDir := filepath.Join("seed-corpora", "FuzzPqAddressParse")
	for _, seed := range loadStringSeeds(f, corpusDir) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		checkPqAddressInvariants(t, s)
	})
}

type lookupVectorFile struct {
	Description     string            `json:"description"`
	MaxLookupLength int               `json:"max_lookup_length"`
	Probe           map[string]string `json:"probe"`
	Cases           []struct {
		Name           string `json:"name"`
		Network        string `json:"network"`
		Address        string `json:"address"`
		UAValid        bool   `json:"ua_valid"`
		LookupEligible bool   `json:"lookup_eligible"`
		Canonical      string `json:"canonical"`
		Format         uint8  `json:"format"`
		Scheme         uint8  `json:"scheme"`
		CommitmentHex  string `json:"commitment_hex"`
	} `json:"cases"`
}

var netToHRP = map[string]string{
	"main":    pqaddress.HRPMainnet,
	"test":    pqaddress.HRPTestnet,
	"regtest": pqaddress.HRPRegtest,
}

// TestPqAddressReachabilityAndSelfVectors checks lightwalletd's own 74 vectors and
// runs all corpus seeds while printing reachability counts.
func TestPqAddressReachabilityAndSelfVectors(t *testing.T) {
	corpusDir := filepath.Join("seed-corpora", "FuzzPqAddressParse")
	seeds := loadStringSeeds(t, corpusDir)
	for _, s := range seeds {
		checkPqAddressInvariants(t, s)
	}
	t.Logf("corpus reachability: seeds=%d execs=%d accepted=%d rejected=%d metadata_stripped=%d wrong_net=%d structured=%d",
		len(seeds), pqAddrExecs.Load(), pqAddrAccepted.Load(), pqAddrRejected.Load(),
		pqAddrMetadataStripped.Load(), pqAddrWrongNetHits.Load(), pqAddrStructuredHits.Load())
	if pqAddrAccepted.Load() == 0 || pqAddrRejected.Load() == 0 || pqAddrMetadataStripped.Load() == 0 {
		t.Fatalf("insufficient seed reachability: accepted=%d rejected=%d metadata_stripped=%d",
			pqAddrAccepted.Load(), pqAddrRejected.Load(), pqAddrMetadataStripped.Load())
	}

	// Verify 100% agreement on lightwalletd's own pinned 74 vectors (32-byte 0x04).
	lwdPath := filepath.Join("..", "..", "..", "..", "..", "..", "lightwalletd.tf-fuzz-pin", "pqaddress", "testdata", "pq_ua_lookup_vectors.json")
	raw, err := os.ReadFile(lwdPath)
	if err != nil {
		t.Fatalf("read lightwalletd vectors: %v", err)
	}
	var vf lookupVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal lightwalletd vectors: %v", err)
	}
	if len(vf.Cases) != 74 {
		t.Fatalf("expected 74 lightwalletd vectors, got %d", len(vf.Cases))
	}
	for _, c := range vf.Cases {
		hrp := netToHRP[c.Network]
		lock, err := pqaddress.Parse(c.Address, hrp)
		if !c.LookupEligible {
			if err == nil {
				t.Errorf("lightwalletd vector %s/%s unexpectedly accepted", c.Name, c.Network)
			}
			continue
		}
		if err != nil {
			t.Errorf("lightwalletd vector %s/%s failed: %v", c.Name, c.Network, err)
			continue
		}
		if lock.Format != c.Format || lock.Scheme != c.Scheme || hex.EncodeToString(lock.Commitment[:]) != c.CommitmentHex {
			t.Errorf("lightwalletd vector %s/%s lock mismatch: %+v", c.Name, c.Network, lock)
		}
		if got := pqaddress.Encode(hrp, lock); got != c.Canonical {
			t.Errorf("lightwalletd vector %s/%s canonical %q != %q", c.Name, c.Network, got, c.Canonical)
		}
	}
}

// TestPqAddressRustCommon74Differential asserts agreement between Go lightwalletd/pqaddress
// (ec48c79) and Common's 74 Rust-verified PQ lookup vectors (common.tf-fuzz-pin, 33-byte 0x04).
// On disagreement, writes the minimized distinguishing artifact and fails (never swallows errors).
func TestPqAddressRustCommon74Differential(t *testing.T) {
	commonPath := filepath.Join("..", "..", "..", "..", "..", "..", "common.tf-fuzz-pin", "crates", "zcash_address", "src", "kind", "unified", "pq_ua_lookup_vectors.json")
	raw, err := os.ReadFile(commonPath)
	if err != nil {
		t.Fatalf("read Common 74 PQ lookup vectors: %v", err)
	}
	var vf lookupVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal Common vectors: %v", err)
	}
	if len(vf.Cases) != 74 {
		t.Fatalf("expected 74 Common vectors, got %d", len(vf.Cases))
	}

	type disagreement struct {
		Name          string `json:"name"`
		Network       string `json:"network"`
		HRP           string `json:"hrp"`
		Address       string `json:"address"`
		RustExpected  string `json:"rust_common_expected"`
		GoActual      string `json:"go_lightwalletd_actual"`
		RootCause     string `json:"root_cause"`
	}
	var diffs []disagreement
	var agreed int
	for _, c := range vf.Cases {
		hrp := netToHRP[c.Network]
		lock, err := pqaddress.Parse(c.Address, hrp)
		rustOK := c.LookupEligible
		goOK := err == nil
		if rustOK != goOK {
			var goDesc string
			if goOK {
				goDesc = fmt.Sprintf("Ok(format=%d,scheme=%d,commitment=%x,canonical=%s)",
					lock.Format, lock.Scheme, lock.Commitment, pqaddress.Encode(hrp, lock))
			} else {
				goDesc = "Err(" + err.Error() + ")"
			}
			rustDesc := "Err(ineligible)"
			if rustOK {
				rustDesc = fmt.Sprintf("Ok(format=%d,scheme=%d,commitment=%s,canonical=%s)",
					c.Format, c.Scheme, c.CommitmentHex, c.Canonical)
			}
			diffs = append(diffs, disagreement{
				Name:         c.Name,
				Network:      c.Network,
				HRP:          hrp,
				Address:      c.Address,
				RustExpected: rustDesc,
				GoActual:     goDesc,
				RootCause:    "lightwalletd.pq@ec48c79 expects 32-byte 0x04 receiver (commitment only); Common@1e80812d8 / ZIP 316 R2 uses 33-byte 0x04 receiver (scheme byte || 32-byte commitment)",
			})
			continue
		}
		if rustOK && goOK {
			if lock.Format != c.Format || lock.Scheme != c.Scheme ||
				hex.EncodeToString(lock.Commitment[:]) != c.CommitmentHex ||
				pqaddress.Encode(hrp, lock) != c.Canonical {
				diffs = append(diffs, disagreement{
					Name:         c.Name,
					Network:      c.Network,
					HRP:          hrp,
					Address:      c.Address,
					RustExpected: fmt.Sprintf("Ok(canonical=%s)", c.Canonical),
					GoActual:     fmt.Sprintf("Ok(canonical=%s)", pqaddress.Encode(hrp, lock)),
					RootCause:    "lock or canonical encoding mismatch",
				})
				continue
			}
		}
		agreed++
	}

	if len(diffs) > 0 {
		artDir := filepath.Join("..", "..", "reproducers", "lightwalletd")
		_ = os.MkdirAll(artDir, 0o755)
		// Save smallest distinguishing case + summary
		minDiff := diffs[0]
		for _, d := range diffs[1:] {
			if len(d.Address) < len(minDiff.Address) {
				minDiff = d
			}
		}
		summary := map[string]any{
			"target":              "FuzzPqAddressParse",
			"go_pin":              "lightwalletd.pq@ec48c79055",
			"rust_pin":            "common@1e80812d8",
			"total_common_cases":  len(vf.Cases),
			"agreed":              agreed,
			"disagreed":           len(diffs),
			"minimized_case":      minDiff,
			"all_disagreements":   diffs,
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		_ = os.WriteFile(filepath.Join(artDir, "disagreement_common_74_vectors.json"), buf.Bytes(), 0o644)
		_ = os.WriteFile(filepath.Join(artDir, "minimized_disagreement_address.txt"), []byte(minDiff.Address+"\n"), 0o644)
		t.Fatalf("Rust(Common 74 vectors) vs Go(lightwalletd@ec48c79) disagreed on %d/%d cases (agreed=%d). Minimized case: %s (%s): rust=%s go=%s",
			len(diffs), len(vf.Cases), agreed, minDiff.Name, minDiff.Address, minDiff.RustExpected, minDiff.GoActual)
	}
}
