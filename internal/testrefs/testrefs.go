// Package testrefs builds SYNTHETIC "vendor" reference values for tests. This repository ships no NVIDIA RIM content:
// vendor reference values come from NVIDIA's RIM service, fetched by the operator (cmd/nvgpu-refvals), and the
// opt-in test NVGPU_FETCH_RIMS=1 does the same at run time.
//
// To exercise the vendor path offline, the values here are made from the measurements in our own Server Edition
// capture (testdata/fixtures/gpu/se-c01), i.e. device output that is already in the fixtures:
//
//   - VBIOS value: the capture's digests at the VBIOS block indexes (the indexes of the owner enrolment in
//     refvals/rvps-owner-maxq.json, our own measurement of our own card);
//   - driver value: the capture's digests at every other non-zero block.
//
// They sit under the vendor namespace and the real RIM ids, because the appraisal derives the id from signed report
// fields; only the content is synthetic. They match the boards for the same reason a correct vendor value would,
// which is what the logic under test needs; they say nothing about what NVIDIA publishes.
//
// The H100 values (Hopper, HopperUncovered) are made the same way from our two H100 captures, with a VBIOS/driver
// split of our own (see Hopper); the G4 values (G4) from our G4 Server Edition capture.
//
// RIMDoc wraps such a value in a SYNTHETIC RIM-service document (our own XML in the shape of NVIDIA's SWID RIMs, with
// opaque-data records of our choosing), so tests can run the conversion as well. No NVIDIA RIM is copied: the
// digests are the captures', the records are made up.
package testrefs

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/fixtures"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/nvgpu"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/pkg/refvals"
)

// Owner is the owner enrolment fixture (our Max-Q's VBIOS measured on 2026-11-09).
const Owner = "rvps-owner-maxq.json"

// Facts verifies a standalone GPU capture (at its capture time) and returns its signed facts.
func Facts(t testing.TB, name string) *nvgpu.Result {
	t.Helper()
	rep, chain, n := fixtures.GPU(t, name)
	v, err := nvgpu.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	at := fixtures.GroupOf(t, "gpu/"+name).Time(t)
	v.Clock = func() time.Time { return at }
	r, err := v.Verify(nvgpu.Evidence{Report: rep, CertChain: chain}, n)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

// VBIOSBlocks returns the VBIOS block indexes (from the owner enrolment).
func VBIOSBlocks(t testing.TB) []int {
	t.Helper()
	s, err := refvals.Load(fixtures.Refvals(t, Owner)...)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, v := range s {
		for idx := range v {
			out = append(out, idx)
		}
		break
	}
	sort.Ints(out)
	return out
}

// Vendor returns the synthetic vendor store: the SE's VBIOS value and the GB202 driver value, both from se-c01.
func Vendor(t testing.TB) refvals.Store {
	t.Helper()
	se := Facts(t, "se-c01")
	vb := map[int]bool{}
	for _, i := range VBIOSBlocks(t) {
		vb[i] = true
	}
	vbios, driver := refvals.Value{}, refvals.Value{}
	for idx, d := range se.Measurements {
		switch {
		case vb[idx]:
			vbios[idx] = []string{d}
		case strings.Trim(d, "0") != "":
			driver[idx] = []string{d}
		}
	}
	return refvals.Store{
		refvals.VendorPrefix + se.VbiosRimID:  vbios,
		refvals.VendorPrefix + se.DriverRimID: driver,
	}
}

// Write stores a reference-value store as a JSON file in a test temp dir and returns its path.
func Write(t testing.TB, s refvals.Store) string {
	t.Helper()
	return writeNamed(t, s, "synthetic-vendor.json")
}

func writeNamed(t testing.TB, s refvals.Store, name string) string {
	t.Helper()
	m := map[string]map[string][]string{}
	for id, v := range s {
		m[id] = map[string][]string{}
		for idx, ds := range v {
			m[id][strconv.Itoa(idx)] = ds
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// VendorFile is Write(t, Vendor(t)).
func VendorFile(t testing.TB) string {
	t.Helper()
	return Write(t, Vendor(t))
}

// OwnerFull is the owner enrolment extended the way `nvgpu-refvals enroll -rv` now does it: the 19 enrolled VBIOS
// blocks plus every non-zero block of our own Max-Q capture (maxq-c01) that neither they nor the driver value cover
// (blocks 16 and 44). Our own measurement of our own card, like the enrolment itself. With it the Max-Q has full
// coverage, which the server's default (uncovered_blocks = "refuse") requires.
func OwnerFull(t testing.TB) refvals.Store {
	t.Helper()
	return ownerFullFrom(t, "maxq-c01", Vendor(t))
}

// ownerFullFrom is the owner enrolment (19 VBIOS blocks) extended with every non-zero block of a Max-Q capture that
// neither it nor the driver value of that capture's driver in vendor covers.
func ownerFullFrom(t testing.TB, capture string, vendor refvals.Store) refvals.Store {
	t.Helper()
	owner, err := refvals.Load(fixtures.Refvals(t, Owner)...)
	if err != nil {
		t.Fatal(err)
	}
	mq := Facts(t, capture)
	driver, ok := vendor[refvals.VendorPrefix+mq.DriverRimID]
	if !ok {
		t.Fatalf("%s: no synthetic driver value for %s", capture, mq.DriverRimID)
	}
	for id, v := range owner {
		for idx, d := range mq.Measurements {
			_, inV := v[idx]
			_, inD := driver[idx]
			if !inV && !inD && strings.Trim(d, "0") != "" {
				v[idx] = []string{d}
			}
		}
		owner[id] = v
	}
	return owner
}

// The lab boards under driver 620.70.10 (testdata/fixtures/gpu, 2026-12-29): the cards of se-c01 and maxq-c01 after
// a driver change.
const (
	SEDrv620   = "se-drv620-c01"
	MaxQDrv620 = "maxq-drv620-c01"
)

// OwnerFullDrv620 is OwnerFull for the Max-Q under driver 620.70.10: the same 19 VBIOS blocks, and the blocks the
// driver value of that driver (CaptureStore of the Server Edition under it) leaves uncovered, measured under it.
// What `nvgpu-refvals enroll -rv` made live from this capture; it differs from OwnerFull in block 44.
func OwnerFullDrv620(t testing.TB) refvals.Store {
	t.Helper()
	return ownerFullFrom(t, MaxQDrv620, CaptureStore(t, SEDrv620))
}

// OwnerFullFile is Write(t, OwnerFull(t)).
func OwnerFullFile(t testing.TB) string {
	t.Helper()
	return writeNamed(t, OwnerFull(t), "owner-full.json")
}

// The H100 captures (testdata/fixtures/gpu): one VBIOS (96.00.db.00.02) on two cards, with drivers 580.178.04 and
// 595.91.07.
const (
	H100A580 = "h100-580-c01"
	H100B595 = "h100-595-c01"
)

// Hopper returns synthetic vendor values for the two H100 captures: one VBIOS value (their common VBIOS RIM id) and
// one driver value per driver RIM id.
//
// The VBIOS/driver block split is ours, not NVIDIA's (it is not taken from NVIDIA's RIMs and need not agree with
// them): a non-zero block whose digest is the same in both captures (same VBIOS, another card, another driver) goes
// into the VBIOS value; a non-zero block whose digest differs goes into the driver value of each capture's driver.
// With these values every non-zero block of both cards is covered, so they appraise as gpu:coverage:full. (The live
// run on 2026-12-02 used NVIDIA's real RIMs, which left one block uncovered: gpu:coverage:partial.)
func Hopper(t testing.TB) refvals.Store {
	t.Helper()
	a, b := Facts(t, H100A580), Facts(t, H100B595)
	if a.VbiosRimID != b.VbiosRimID || a.DriverRimID == b.DriverRimID {
		t.Fatalf("H100 captures: VBIOS %s / %s, drivers %s / %s: want one VBIOS, two drivers",
			a.VbiosRimID, b.VbiosRimID, a.DriverRimID, b.DriverRimID)
	}
	vbios, da, db := refvals.Value{}, refvals.Value{}, refvals.Value{}
	for idx, d := range a.Measurements {
		e := b.Measurements[idx]
		switch {
		case d == e && strings.Trim(d, "0") != "":
			vbios[idx] = []string{d}
		case d != e:
			if strings.Trim(d, "0") != "" {
				da[idx] = []string{d}
			}
			if strings.Trim(e, "0") != "" {
				db[idx] = []string{e}
			}
		}
	}
	for idx, e := range b.Measurements { // blocks only B reports (none in the captures; kept for completeness)
		if _, inA := a.Measurements[idx]; !inA && strings.Trim(e, "0") != "" {
			db[idx] = []string{e}
		}
	}
	if len(vbios) == 0 || len(da) == 0 || len(db) == 0 {
		t.Fatalf("H100 split: %d VBIOS, %d + %d driver blocks", len(vbios), len(da), len(db))
	}
	return refvals.Store{
		refvals.VendorPrefix + a.VbiosRimID:  vbios,
		refvals.VendorPrefix + a.DriverRimID: da,
		refvals.VendorPrefix + b.DriverRimID: db,
	}
}

// HopperUncovered is Hopper with one non-zero block left out of the VBIOS value, to exercise uncovered_blocks; it
// returns that block. The block is chosen arbitrarily (the VBIOS value's lowest index), not to mirror the live run.
func HopperUncovered(t testing.TB) (refvals.Store, int) {
	t.Helper()
	s := Hopper(t)
	id := refvals.VendorPrefix + Facts(t, H100A580).VbiosRimID
	low := -1
	for idx := range s[id] {
		if low < 0 || idx < low {
			low = idx
		}
	}
	delete(s[id], low)
	return s, low
}

// HopperFile is Write(t, Hopper(t)).
func HopperFile(t testing.TB) string {
	t.Helper()
	return writeNamed(t, Hopper(t), "synthetic-vendor-h100.json")
}

// HopperUncoveredFile writes HopperUncovered and returns its path and the uncovered block.
func HopperUncoveredFile(t testing.TB) (string, int) {
	t.Helper()
	s, blk := HopperUncovered(t)
	return writeNamed(t, s, "synthetic-vendor-h100-uncovered.json"), blk
}

// G4Capture is the G4 Server Edition capture (driver 595.91.07, legacy opaque data); G4ReadyCapture the same card
// after the ready state was set.
const (
	G4Capture      = "g4-se-c01"
	G4ReadyCapture = "g4-se-ready-c01"
	// G4Drv595Capture and G4Drv620Capture are a second GCP G4 card (VBIOS 98.02.AF.00.0D) in one boot before and
	// after the driver change from 595.91.07 to 620.70.10: legacy opaque data, then NVDAOD with field 37.
	G4Drv595Capture = "g4-se-drv595-c01"
	G4Drv620Capture = "g4-se-drv620-c01"
)

// CaptureStore returns synthetic vendor values for a Server Edition capture, split as Vendor splits se-c01: the
// capture's own digests at the VBIOS block indexes (VBIOSBlocks) under its VBIOS RIM id, every other non-zero block
// under its driver RIM id. Full coverage.
func CaptureStore(t testing.TB, name string) refvals.Store {
	t.Helper()
	g := Facts(t, name)
	vb := map[int]bool{}
	for _, i := range VBIOSBlocks(t) {
		vb[i] = true
	}
	vbios, driver := refvals.Value{}, refvals.Value{}
	for idx, d := range g.Measurements {
		switch {
		case vb[idx]:
			vbios[idx] = []string{d}
		case strings.Trim(d, "0") != "":
			driver[idx] = []string{d}
		}
	}
	return refvals.Store{
		refvals.VendorPrefix + g.VbiosRimID:  vbios,
		refvals.VendorPrefix + g.DriverRimID: driver,
	}
}

// MinSVNResource is a synthetic opaque-data RIM resource for field typeID (index 0x1000 + typeID) with the given
// minSvn attribute value and includeInResult ("" leaves it out), in the ns3 namespace RIMDoc declares.
func MinSVNResource(typeID uint16, name, minSvn, include string) string {
	r := fmt.Sprintf(`<ns0:Resource type="Measurement" index="%d" active="True" alternatives="1" ns3:minSvn="%s"`,
		refvals.OpaqueRIMIndexBase+int(typeID), minSvn)
	if include != "" {
		r += ` ns3:includeInResult="` + include + `"`
	}
	return r + ` name="` + name + `" size="1"/>`
}

// RIMDoc builds a SYNTHETIC RIM-service document ({"id", "rim", "sha256"}) for id: one active measurement resource
// per block of v (index = block - 1, Hash0..n = the allowed digests), then the extra resources verbatim.
func RIMDoc(t testing.TB, id string, v refvals.Value, extra ...string) []byte {
	t.Helper()
	idx := make([]int, 0, len(v))
	for i := range v {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	x := `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" ` +
		`xmlns:ns0="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ns2="http://www.w3.org/2001/04/xmlenc#sha384" ` +
		`xmlns:ns3="` + refvals.NS3OpaqueDataURI + `" name="SYNTHETIC" version="1.0"><ns0:Payload>`
	for _, i := range idx {
		x += fmt.Sprintf(`<ns0:Resource type="Measurement" index="%d" active="True" alternatives="%d"`, i-1, len(v[i]))
		for n, d := range v[i] {
			x += fmt.Sprintf(` ns2:Hash%d="%s"`, n, d)
		}
		x += fmt.Sprintf(` name="Measurement_%d" size="48"/>`, i-1)
	}
	for _, e := range extra {
		x += e
	}
	x += `</ns0:Payload></SoftwareIdentity>`
	sum := sha256.Sum256([]byte(x))
	doc, err := json.Marshal(map[string]string{"id": id, "rim": base64.StdEncoding.EncodeToString([]byte(x)), "sha256": hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// G4Refs converts synthetic RIM documents for the G4 values (G4) into a reference-value set, with the given extra
// resources in the VBIOS RIM and in the driver RIM.
func G4Refs(t testing.TB, vbiosExtra, driverExtra []string) refvals.Refs {
	t.Helper()
	return CaptureRefs(t, G4Capture, vbiosExtra, driverExtra)
}

// CaptureRefs is G4Refs for any Server Edition capture (CaptureStore's values through synthetic RIM documents).
func CaptureRefs(t testing.TB, name string, vbiosExtra, driverExtra []string) refvals.Refs {
	t.Helper()
	g := Facts(t, name)
	s := CaptureStore(t, name)
	out := refvals.Refs{Values: refvals.Store{}, MinSVN: refvals.MinSVNs{}}
	for _, c := range []struct {
		id    string
		extra []string
	}{{g.VbiosRimID, vbiosExtra}, {g.DriverRimID, driverExtra}} {
		r, err := refvals.ConvertRIM(RIMDoc(t, c.id, s[refvals.VendorPrefix+c.id], c.extra...))
		if err != nil {
			t.Fatalf("synthetic RIM %s: %v", c.id, err)
		}
		out.Values[refvals.VendorPrefix+r.ID] = r.Value
		if len(r.MinSVN) > 0 {
			out.MinSVN[refvals.VendorPrefix+r.ID] = r.MinSVN
		}
	}
	return out
}

// WriteRefs stores a reference-value set as a JSON file in a test temp dir and returns its path.
func WriteRefs(t testing.TB, r refvals.Refs) string {
	t.Helper()
	raw, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "synthetic-refs.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// DeviceSelectors returns the gpu:device selectors for GPU evidence, read from each chain's second certificate (the
// device identity's subject serial), WITHOUT verifying anything: for building the expected selectors of a recording
// made before gpu:device was emitted by every attestor. The plugin's own value comes from the verified chain.
func DeviceSelectors(t testing.TB, gpus []nvgpu.Evidence) []string {
	t.Helper()
	var out []string
	for i, g := range gpus {
		rest := g.CertChain
		var certs []*x509.Certificate
		for len(certs) < 2 {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				t.Fatalf("GPU %d: chain has %d certificates", i, len(certs))
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatalf("GPU %d: %v", i, err)
			}
			certs = append(certs, c)
		}
		out = append(out, "gpu:device:"+strings.ToUpper(certs[1].Subject.SerialNumber))
	}
	sort.Strings(out)
	return out
}

// H100Block10 is the H100 measurement block NVIDIA's RIMs for VBIOS 96.00.db.00.02 and drivers 580/595 leave
// uncovered (the GCP live run, 2026-12-02; DESIGN §11). Its digest is the same on both captured cards under both
// drivers, so it follows the VBIOS (or the board), not the driver.
const H100Block10 = 10

// HopperWithout is Hopper with block blk removed from the value that covers it, as NVIDIA's real values leave block
// 10 uncovered (H100Block10). The values stay synthetic; only the gap mirrors the live run.
func HopperWithout(t testing.TB, blk int) refvals.Store {
	t.Helper()
	s := Hopper(t)
	found := false
	for _, v := range s {
		if _, ok := v[blk]; ok {
			delete(v, blk)
			found = true
		}
	}
	if !found {
		t.Fatalf("no synthetic Hopper value covers block %d", blk)
	}
	return s
}

// H100C595 is the H100 of the v0.3.0 run (GCP, 2026-12-28; testdata/fixtures/gpu): a third card with the same VBIOS
// (96.00.db.00.02) and driver 595.112.07.
const H100C595 = "h100-595112-c01"

// HopperC returns synthetic vendor values for the third H100 capture (H100C595): a VBIOS value of the non-zero blocks
// whose digest is the same on all three captured cards (under three drivers), and a driver value, under the capture's
// driver RIM id, of its other non-zero blocks. As with Hopper, the split is ours, not NVIDIA's.
//
// It differs from Hopper's split in one block: block 35 has one digest under drivers 580.178.04 and 595.91.07 and
// another under 595.112.07, so here it belongs to the driver value. A store for one card only: it does not appraise
// the two earlier cards.
func HopperC(t testing.TB) refvals.Store {
	t.Helper()
	a, b, c := Facts(t, H100A580), Facts(t, H100B595), Facts(t, H100C595)
	if c.VbiosRimID != a.VbiosRimID || c.DriverRimID == a.DriverRimID || c.DriverRimID == b.DriverRimID {
		t.Fatalf("H100 captures: VBIOS %s / %s, drivers %s / %s / %s: want one VBIOS, three drivers",
			a.VbiosRimID, c.VbiosRimID, a.DriverRimID, b.DriverRimID, c.DriverRimID)
	}
	vbios, driver := refvals.Value{}, refvals.Value{}
	for idx, d := range c.Measurements {
		switch {
		case strings.Trim(d, "0") == "":
		case a.Measurements[idx] == d && b.Measurements[idx] == d:
			vbios[idx] = []string{d}
		default:
			driver[idx] = []string{d}
		}
	}
	if len(vbios) == 0 || len(driver) == 0 {
		t.Fatalf("H100 split for %s: %d VBIOS, %d driver blocks", H100C595, len(vbios), len(driver))
	}
	return refvals.Store{
		refvals.VendorPrefix + c.VbiosRimID:  vbios,
		refvals.VendorPrefix + c.DriverRimID: driver,
	}
}

// HopperCWithout is HopperC with block blk removed from the value that covers it. With H100Block10 it has the gap
// NVIDIA's real values had in the live run of 2026-12-28, so a replay under the live policy (uncovered_blocks =
// "report") gives the live server's selectors exactly, gpu:coverage:partial included.
func HopperCWithout(t testing.TB, blk int) refvals.Store {
	t.Helper()
	s := HopperC(t)
	found := false
	for _, v := range s {
		if _, ok := v[blk]; ok {
			delete(v, blk)
			found = true
		}
	}
	if !found {
		t.Fatalf("no synthetic value for %s covers block %d", H100C595, blk)
	}
	return s
}

// HopperCLiveFile writes HopperCWithout(t, H100Block10): the synthetic stand-in for the reference values of the
// 2026-12-28 live run.
func HopperCLiveFile(t testing.TB) string {
	t.Helper()
	return writeNamed(t, HopperCWithout(t, H100Block10), "synthetic-vendor-h100-c-live.json")
}

// OwnerValue is an owner VBIOS value (owner/nvidia/rim/<VBIOS RIM id>) of the given blocks, with the capture's own
// digests: what `nvgpu-refvals enroll -blocks ...` makes from that capture.
func OwnerValue(t testing.TB, capture string, blocks ...int) refvals.Store {
	t.Helper()
	g := Facts(t, capture)
	v := refvals.Value{}
	for _, b := range blocks {
		d, ok := g.Measurements[b]
		if !ok {
			t.Fatalf("%s has no block %d", capture, b)
		}
		v[b] = []string{d}
	}
	return refvals.Store{refvals.OwnerPrefix + g.VbiosRimID: v}
}

// WriteNamed stores a reference-value store as a JSON file of the given name in a test temp dir.
func WriteNamed(t testing.TB, s refvals.Store, name string) string {
	t.Helper()
	return writeNamed(t, s, name)
}
