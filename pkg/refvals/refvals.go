// Package refvals appraises a verified GPU's measurements against reference values.
//
// Two namespaces:
//
//	nvidia/rim/<rim id>        vendor: content of an NVIDIA-signed RIM (driver and, where published, VBIOS)
//	owner/nvidia/rim/<rim id>  owner:  digests enrolled by the operator from a capture of their own card
//
// Value layout: {"<SPDM block index>": ["<sha384 hex>", ...]} (alternatives allowed per block).
// Rules: the driver value is vendor-only; for the VBIOS a usable vendor value always wins and an owner value is used
// only when NVIDIA published none; an empty value never counts; every block of the chosen values must match.
// Measured blocks that no value covers are reported, not enforced.
package refvals

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
)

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

// Load reads one or more JSON files in the lab layout and merges them (later files may not redefine an id).
func Load(paths ...string) (Store, error) {
	s := Store{}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if fi.Size() > MaxFileSize {
			return nil, fmt.Errorf("%s: %d bytes, limit %d", p, fi.Size(), MaxFileSize)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		one, err := Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for id, v := range one {
			if _, dup := s[id]; dup {
				return nil, fmt.Errorf("%s: reference value %q defined twice", p, id)
			}
			s[id] = v
		}
	}
	return s, nil
}

// Parse decodes one reference-value document and validates it: ids carry the vendor or owner prefix, block indexes
// are SPDM measurement indexes (1-254), digests are SHA-256/384/512 in hex. Digests are stored lower-case.
func Parse(raw []byte) (Store, error) {
	if len(raw) > MaxFileSize {
		return nil, fmt.Errorf("%d bytes, limit %d", len(raw), MaxFileSize)
	}
	// encoding/json would let a repeated id or block index silently replace the first one.
	if err := jsonstrict.CheckKeys(raw, nil); err != nil {
		return nil, err
	}
	var m map[string]map[string][]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	s := Store{}
	for id, blocks := range m {
		rest, ok := strings.CutPrefix(id, VendorPrefix)
		if !ok {
			rest, ok = strings.CutPrefix(id, OwnerPrefix)
		}
		if !ok || rest == "" {
			return nil, fmt.Errorf("reference value id %q: want %s<rim id> or %s<rim id>", id, VendorPrefix, OwnerPrefix)
		}
		v := Value{}
		for k, digests := range blocks {
			idx, err := strconv.Atoi(k)
			if err != nil || idx < 1 || idx > 254 || strconv.Itoa(idx) != k {
				return nil, fmt.Errorf("%s: block %q is not an SPDM measurement index (1-254)", id, k)
			}
			for _, d := range digests {
				if !isDigestHex(d) {
					return nil, fmt.Errorf("%s: block %d: %q is not a SHA-256/384/512 hex digest", id, idx, d)
				}
				v[idx] = append(v[idx], strings.ToLower(d))
			}
			if _, present := v[idx]; !present {
				v[idx] = nil // an empty list stays visible: it makes the whole value unusable (see usable)
			}
		}
		s[id] = v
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

// Appraisal is the outcome for one GPU.
type Appraisal struct {
	Pass          bool
	Endorser      string // "vendor", "owner" or "none" (who supplied the VBIOS value)
	VbiosMatched  int
	VbiosTotal    int
	DriverMatched int
	DriverTotal   int
	Mismatched    []int // blocks of the chosen values whose measurement is not allowed
	Uncovered     []int // measured, non-zero blocks no chosen value covers (reported only)
	Reason        string
}

// Appraise checks measurements (block -> hex digest) for the given RIM ids.
func (s Store) Appraise(measurements map[int]string, vbiosRimID, driverRimID string) Appraisal {
	a := Appraisal{Endorser: "none"}
	driver := s[VendorPrefix+driverRimID]
	vbios, endorser := s[VendorPrefix+vbiosRimID], "vendor"
	if !usable(vbios) {
		vbios, endorser = s[OwnerPrefix+vbiosRimID], "owner"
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
	sort.Ints(a.Mismatched)
	for idx, m := range measurements {
		_, inV := vbios[idx]
		_, inD := driver[idx]
		if !inV && !inD && strings.Trim(m, "0") != "" {
			a.Uncovered = append(a.Uncovered, idx)
		}
	}
	sort.Ints(a.Uncovered)
	a.Pass = len(a.Mismatched) == 0
	if !a.Pass {
		a.Reason = fmt.Sprintf("measurement mismatch in blocks %v", a.Mismatched)
	}
	return a
}
