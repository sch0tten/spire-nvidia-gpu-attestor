// Package refvals appraises a verified GPU's measurements against reference values.
//
// Two namespaces:
//
//	nvidia/rim/<rim id>        vendor: content of an NVIDIA-signed RIM (driver and, where published, VBIOS)
//	owner/nvidia/rim/<rim id>  owner:  digests enrolled by the operator from a capture of their own card
//
// Value layout: {"<SPDM block index>": ["<sha384 hex>", ...]} (alternatives allowed per block), plus optional min-SVN
// records under "min_svn" (minsvn.go; Refs, LoadRefs).
// Rules: the driver value is vendor-only; for the VBIOS a usable vendor value always wins and an owner value is used
// only when NVIDIA published none; an empty value never counts; every block of the chosen values must match, and
// every min-SVN record of the chosen values must hold. Measured blocks that no value covers are reported, not
// enforced. With Options.OwnerSupplement (opt-in) an owner VBIOS value is also checked on top of a usable vendor VBIOS
// value for the same RIM id: it can only add constraints (AppraiseGPUWith).
package refvals

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
)

// Store key prefixes: VendorPrefix + RIM id is NVIDIA's value for that RIM, OwnerPrefix + RIM id the owner's.
const (
	VendorPrefix = "nvidia/rim/"
	OwnerPrefix  = "owner/nvidia/rim/"
)

// Value is one reference value: SPDM block index -> allowed digests (lower-case hex).
type Value map[int][]string

// Store holds reference values by full id (with namespace prefix).
type Store map[string]Value

// MaxFileSize bounds one reference-value file (NVIDIA's full GB202 set is ~13 KB).
const MaxFileSize = 4 << 20

// Load reads one or more JSON files in the lab layout and merges them (later files may not redefine an id). It
// refuses files with min-SVN records, because a Store cannot carry them: read those with LoadRefs.
func Load(paths ...string) (Store, error) {
	r, err := LoadRefs(paths...)
	if err != nil {
		return nil, err
	}
	if err := noRecords(r); err != nil {
		return nil, err
	}
	return r.Values, nil
}

func noRecords(r Refs) error {
	if len(r.MinSVN) == 0 {
		return nil
	}
	ids := make([]string, 0, len(r.MinSVN))
	for id := range r.MinSVN {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return fmt.Errorf("%s carries min-SVN records, which a Store cannot hold: load the file with LoadRefs", ids[0])
}

// LoadRefs reads one or more JSON files in the lab layout, min-SVN records included, and merges them (later files may
// not redefine an id).
func LoadRefs(paths ...string) (Refs, error) {
	s := Refs{Values: Store{}, MinSVN: MinSVNs{}}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return Refs{}, err
		}
		if fi.Size() > MaxFileSize {
			return Refs{}, fmt.Errorf("%s: %d bytes, limit %d", p, fi.Size(), MaxFileSize)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return Refs{}, err
		}
		one, err := ParseRefs(raw)
		if err != nil {
			return Refs{}, fmt.Errorf("%s: %w", p, err)
		}
		for id, v := range one.Values {
			if _, dup := s.Values[id]; dup {
				return Refs{}, fmt.Errorf("%s: reference value %q defined twice", p, id)
			}
			s.Values[id] = v
		}
		for id, r := range one.MinSVN {
			s.MinSVN[id] = r
		}
	}
	return s, nil
}

// Parse decodes one reference-value document and validates it: ids carry the vendor or owner prefix, block indexes
// are SPDM measurement indexes (1-254), digests are SHA-256/384/512 in hex. Digests are stored lower-case. It refuses
// a document with min-SVN records (a Store cannot carry them): use ParseRefs.
func Parse(raw []byte) (Store, error) {
	r, err := ParseRefs(raw)
	if err != nil {
		return nil, err
	}
	if err := noRecords(r); err != nil {
		return nil, err
	}
	return r.Values, nil
}

// ParseRefs is Parse with min-SVN records: an id's object may hold, next to its blocks, a non-empty "min_svn" list of
// {"type_id": 0-65535, "name": "<A-Za-z0-9_.->", "min_svn": <u64>, "include_in_result": true|false (optional)}
// records, keys exact, no type or name twice in one value.
func ParseRefs(raw []byte) (Refs, error) {
	if len(raw) > MaxFileSize {
		return Refs{}, fmt.Errorf("%d bytes, limit %d", len(raw), MaxFileSize)
	}
	// encoding/json would let a repeated id or block index silently replace the first one.
	if err := jsonstrict.CheckKeys(raw, nil); err != nil {
		return Refs{}, err
	}
	var m map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return Refs{}, err
	}
	s := Refs{Values: Store{}, MinSVN: MinSVNs{}}
	for id, blocks := range m {
		rest, ok := strings.CutPrefix(id, VendorPrefix)
		if !ok {
			rest, ok = strings.CutPrefix(id, OwnerPrefix)
		}
		if !ok || rest == "" {
			return Refs{}, fmt.Errorf("reference value id %q: want %s<rim id> or %s<rim id>", id, VendorPrefix, OwnerPrefix)
		}
		v := Value{}
		for k, rawDigests := range blocks {
			if k == MinSVNKey {
				recs, err := parseRecordsJSON(rawDigests)
				if err != nil {
					return Refs{}, fmt.Errorf("%s: %s: %w", id, MinSVNKey, err)
				}
				s.MinSVN[id] = recs
				continue
			}
			idx, err := strconv.Atoi(k)
			if err != nil || idx < 1 || idx > 254 || strconv.Itoa(idx) != k {
				return Refs{}, fmt.Errorf("%s: block %q is not an SPDM measurement index (1-254)", id, k)
			}
			var digests []string
			if err := json.Unmarshal(rawDigests, &digests); err != nil {
				return Refs{}, fmt.Errorf("%s: block %d: %w", id, idx, err)
			}
			for _, d := range digests {
				if !isDigestHex(d) {
					return Refs{}, fmt.Errorf("%s: block %d: %q is not a SHA-256/384/512 hex digest", id, idx, d)
				}
				v[idx] = append(v[idx], strings.ToLower(d))
			}
			if _, present := v[idx]; !present {
				v[idx] = nil // an empty list stays visible: it makes the whole value unusable (see usable)
			}
		}
		if len(v) == 0 && len(s.MinSVN[id]) > 0 {
			// a value with no block is unusable, so its floors would be dropped without a word (review L2)
			return Refs{}, fmt.Errorf("%s: %s records but no measurement block: the value would be unusable and its floors ignored", id, MinSVNKey)
		}
		s.Values[id] = v
	}
	return s, nil
}

func isDigestHex(d string) bool {
	switch len(d) {
	case 64, 96, 128:
	default:
		return false
	}
	_, err := hex.DecodeString(d)
	return err == nil
}

func usable(v Value) bool {
	if len(v) == 0 {
		return false
	}
	for _, d := range v {
		if len(d) == 0 {
			return false
		}
	}
	return true
}

// Owner-value modes: the servers' owner_values key (Options.OwnerSupplement is OwnerSupplement).
const (
	OwnerFallback   = "fallback"   // default: an owner VBIOS value only where no usable vendor value exists
	OwnerSupplement = "supplement" // also on top of a usable vendor VBIOS value (Options.OwnerSupplement)
)

// Options changes how reference values are chosen. The zero value is the default (and the only behaviour before
// owner supplements existed).
type Options struct {
	// OwnerSupplement checks a usable owner value for the GPU's VBIOS RIM id on top of a usable vendor VBIOS value
	// (where there is none, the owner value is the VBIOS value, as by default). The owner value only adds
	// constraints: every block it lists must match as well (where it and a vendor value cover the same block, both
	// must match), blocks only it covers count as covered (Appraisal.SupplementCovered), and its min-SVN records apply
	// next to the vendor values'. It never replaces or relaxes a vendor digest or record. An owner value that exists
	// but is unusable (no block, or a block without a digest) fails the GPU. Owner driver values stay unused.
	OwnerSupplement bool
}

// Coverage of one GPU's non-zero measured blocks (Appraisal.Coverage; the gpu:coverage selector).
const (
	CoverageFull         = "full"         // every one covered by the chosen values
	CoverageSupplemented = "supplemented" // every one covered, some only by an owner supplement
	CoveragePartial      = "partial"      // some covered by nothing
)

// Appraisal is the outcome for one GPU.
type Appraisal struct {
	Pass          bool   // every check passed (Reason says why not)
	Endorser      string // "vendor", "owner" or "none" (who supplied the VBIOS value)
	VbiosMatched  int    // blocks of the chosen VBIOS value that match, of VbiosTotal
	VbiosTotal    int
	DriverMatched int // blocks of the driver value that match, of DriverTotal
	DriverTotal   int
	Mismatched    []int // blocks of the chosen values (owner supplement included) whose measurement is not allowed
	Uncovered     []int // measured, non-zero blocks no chosen value covers (reported only)
	// Supplement is the owner value checked on top of the vendor values (Options.OwnerSupplement), "" when none;
	// SupplementMatched/SupplementTotal count its blocks, SupplementMismatched lists those that do not match and
	// SupplementCovered the measured non-zero blocks that only it covers.
	Supplement           string
	SupplementMatched    int
	SupplementTotal      int
	SupplementMismatched []int
	SupplementCovered    []int
	// MinSVN has one entry per min-SVN record of the chosen values (driver first, then VBIOS; by field type).
	MinSVN []MinSVNCheck
	Reason string // why it did not pass; "" when it did
}

// Appraise checks measurements (block -> hex digest) for the given RIM ids. A Store has no min-SVN records; use
// Refs.AppraiseGPU for values that may carry them.
func (s Store) Appraise(measurements map[int]string, vbiosRimID, driverRimID string) Appraisal {
	return Refs{Values: s}.appraise(measurements, nil, vbiosRimID, driverRimID)
}

// Coverage is CoverageFull, CoverageSupplemented or CoveragePartial.
func (a Appraisal) Coverage() string {
	switch {
	case len(a.Uncovered) > 0:
		return CoveragePartial
	case len(a.SupplementCovered) > 0:
		return CoverageSupplemented
	}
	return CoverageFull
}

// AppraiseGPU checks a verified GPU: its measurements against the digests, and its signed opaque fields against every
// min-SVN record of the chosen driver and VBIOS values (with NVIDIA's SDK semantics, minsvn.go).
func (r Refs) AppraiseGPU(g *nvgpu.Result) Appraisal {
	return r.appraise(g.Measurements, g, g.VbiosRimID, g.DriverRimID)
}

// AppraiseGPUWith is AppraiseGPU with options (Options.OwnerSupplement).
func (r Refs) AppraiseGPUWith(g *nvgpu.Result, o Options) Appraisal {
	return r.appraiseWith(g.Measurements, g, g.VbiosRimID, g.DriverRimID, o)
}

func (r Refs) appraise(measurements map[int]string, g *nvgpu.Result, vbiosRimID, driverRimID string) Appraisal {
	return r.appraiseWith(measurements, g, vbiosRimID, driverRimID, Options{})
}

func (r Refs) appraiseWith(measurements map[int]string, g *nvgpu.Result, vbiosRimID, driverRimID string, o Options) Appraisal {
	s := r.Values
	a := Appraisal{Endorser: "none"}
	driverID := VendorPrefix + driverRimID
	driver := s[driverID]
	vbiosID, endorser := VendorPrefix+vbiosRimID, "vendor"
	vbios := s[vbiosID]
	if !usable(vbios) {
		vbiosID, endorser = OwnerPrefix+vbiosRimID, "owner"
		vbios = s[vbiosID]
	}
	if !usable(vbios) {
		a.Reason = "no usable VBIOS reference value (vendor or owner) for " + vbiosRimID
		return a
	}
	a.Endorser = endorser
	if !usable(driver) {
		a.Reason = "no usable vendor driver reference value for " + driverRimID
		return a
	}
	var supp Value
	if o.OwnerSupplement && endorser == "vendor" {
		if ov, ok := s[OwnerPrefix+vbiosRimID]; ok {
			if !usable(ov) {
				a.Reason = "owner value " + OwnerPrefix + vbiosRimID + " (owner_values = supplement) has no block or a block " +
					"without a digest: it can never match"
				return a
			}
			supp, a.Supplement = ov, OwnerPrefix+vbiosRimID
		}
	}
	check := func(v Value) (matched int) {
		for idx, allowed := range v {
			m, ok := measurements[idx]
			hit := false
			if ok {
				for _, d := range allowed {
					if d == strings.ToLower(m) {
						hit = true
						break
					}
				}
			}
			if hit {
				matched++
			} else {
				a.Mismatched = append(a.Mismatched, idx)
			}
		}
		return matched
	}
	a.VbiosTotal, a.DriverTotal = len(vbios), len(driver)
	a.VbiosMatched = check(vbios)
	a.DriverMatched = check(driver)
	primary := a.Mismatched
	sort.Ints(primary)
	if supp != nil {
		a.Mismatched = nil
		a.SupplementTotal = len(supp)
		a.SupplementMatched = check(supp)
		a.SupplementMismatched = a.Mismatched
		sort.Ints(a.SupplementMismatched)
		a.Mismatched = append(append([]int(nil), primary...), a.SupplementMismatched...)
		sort.Ints(a.Mismatched)
		a.Mismatched = slices.Compact(a.Mismatched)
	}
	for idx, m := range measurements {
		_, inV := vbios[idx]
		_, inD := driver[idx]
		_, inS := supp[idx]
		switch {
		case inV || inD || strings.Trim(m, "0") == "":
		case inS:
			a.SupplementCovered = append(a.SupplementCovered, idx)
		default:
			a.Uncovered = append(a.Uncovered, idx)
		}
	}
	sort.Ints(a.Uncovered)
	sort.Ints(a.SupplementCovered)
	var problems []string
	if len(primary) > 0 {
		problems = append(problems, fmt.Sprintf("measurement mismatch in blocks %v", primary))
	}
	if len(a.SupplementMismatched) > 0 {
		problems = append(problems, fmt.Sprintf("measurement mismatch in blocks %v of the owner value %s (owner_values = supplement)",
			a.SupplementMismatched, a.Supplement))
	}
	drvRecs, vbRecs := r.MinSVN[driverID], r.MinSVN[vbiosID]
	if c := conflict(drvRecs, vbRecs, driverID, vbiosID); c != "" {
		problems = append(problems, c)
	} else if c := supplementConflict(r.MinSVN[a.Supplement], a.Supplement, drvRecs, vbRecs); supp != nil && c != "" {
		problems = append(problems, c)
	} else {
		sets := []struct {
			id   string
			recs []MinSVNRecord
		}{{driverID, drvRecs}, {vbiosID, vbRecs}}
		if supp != nil {
			// an owner supplement's records only add floors; the SDK's driver/VBIOS conflict rule is about NVIDIA's
			// two RIMs and does not apply to them
			sets = append(sets, struct {
				id   string
				recs []MinSVNRecord
			}{a.Supplement, r.MinSVN[a.Supplement]})
		}
		for _, set := range sets {
			for _, rec := range set.recs {
				c := checkMinSVN(rec, set.id, g)
				a.MinSVN = append(a.MinSVN, c)
				if !c.Pass {
					problems = append(problems, c.String())
				}
			}
		}
	}
	a.Pass = len(problems) == 0
	a.Reason = strings.Join(problems, "; ")
	return a
}
