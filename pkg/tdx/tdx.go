// Package tdx verifies an Intel TDX quote (format 4 or 5) with google/go-tdx-guest, against Intel's root of trust
// (pinned, embedded) and Intel collateral the operator saved beforehand (Store: TCB info, QE identity, PCK CRL, root
// CA CRL, fetched once with cmd/tdx-collateral). No network access happens during verification.
//
// A quote passes when:
//   - its ECDSA signature verifies with the attestation key, which the quoting enclave's report binds; that report is
//     signed by the PCK certificate, which chains to the pinned Intel SGX Root CA and is not revoked (PCK CRL, root CA
//     CRL) (go-tdx-guest verify);
//   - the collateral is Intel-signed and current at the attestation clock (TCB info and QE identity before their
//     nextUpdate, CRLs before theirs, issuer certificates valid), the quote's PCK FMSPC/PCEID match the TCB info, the
//     TDX module's MRSIGNERSEAM and SEAM attributes match it, and the quoting enclave matches the QE identity
//     (go-tdx-guest verify);
//   - the TCB levels that apply (platform, TDX module, quoting enclave) all have a status the Verifier accepts (only
//     UpToDate by default, also enforced by go-tdx-guest itself in that case);
//   - report_data equals the value the caller expects (the binding, pkg/evidence), and the TD attributes have DEBUG
//     and MIGRATABLE clear, SEPT_VE_DISABLE set and no bit outside the set go-tdx-guest's validate knows; XFAM within
//     go-tdx-guest's fixed bits.
//
// What a pass identifies is the TD's initial firmware (MRTD) and whatever the firmware and the guest extended into the
// RTMRs; see docs/DESIGN.md §12.
package tdx

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/validate"
	"github.com/google/go-tdx-guest/verify"
)

// intelRootPEM is Intel's SGX Root CA (the same certificate go-tdx-guest embeds as verify/trusted_root.pem;
// SHA-256 fingerprint 44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3, pinned in the tests).
//
//go:embed intel_sgx_root_ca.pem
var intelRootPEM []byte

// IntelRoots returns a pool holding only the pinned Intel SGX Root CA.
func IntelRoots() (*x509.CertPool, error) {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(intelRootPEM) {
		return nil, errors.New("embedded Intel SGX Root CA does not parse")
	}
	return p, nil
}

// Bounds on a quote. A TDX quote with its PCK chain is about 5 KiB. The quote's own fields give its length (header,
// body, signed-data size); what follows is not part of it (go-tdx-guest keeps it as ExtraBytes). GCP's TDX VMs
// returned 4,935-byte quotes zero-padded to 8,000 bytes (the v0.2.0 agent trims that padding): Verify accepts zero
// padding up to MaxQuoteSize and refuses any non-zero byte after the signed data.
const (
	MaxQuoteSize = 32 << 10
	MinQuoteSize = abi.QuoteMinSize
)

// TD attribute bits (Intel TDX module ABI, TDINFO_STRUCT.ATTRIBUTES).
const (
	AttrDebug         = uint64(1) << 0
	AttrSeptVEDisable = uint64(1) << 28
	AttrMigratable    = uint64(1) << 29
)

// Result holds the verified quote's facts.
type Result struct {
	QuoteVersion uint32
	// Measurements (hex, 48 bytes): MRTD is the TD's initial memory (the TDVF firmware); RTMR0-3 are run-time
	// registers the firmware and the guest extend; MR_CONFIG_ID, MR_OWNER and MR_OWNER_CONFIG are set by whoever
	// creates the TD (zero when unset).
	MRTD          string
	RTMRs         [4]string
	MRConfigID    string
	MROwner       string
	MROwnerConfig string
	MRSeam        string // the TDX module's measurement
	TDAttributes  uint64
	XFAM          uint64
	TeeTCBSVN     string // hex, 16 bytes
	// Platform identity, from the Intel-signed PCK certificate.
	FMSPC string
	PPID  string // hex, 16 bytes: the platform's provisioning ID (one per platform, stable across TCB updates)
	// TCB statuses of the levels that apply: the platform's, the TDX module's ("" when TEE_TCB_SVN[1] is 0, i.e. no
	// module identity applies) and the quoting enclave's; the advisories Intel lists for them; the collateral's TCB
	// evaluation data number.
	TCBStatus               string
	TDXModuleTCBStatus      string
	QETCBStatus             string
	AdvisoryIDs             []string
	TCBEvaluationDataNumber int
}

// Statuses returns every TCB status that applies, labelled.
func (r *Result) Statuses() map[string]string {
	m := map[string]string{"tcb_status": r.TCBStatus, "qe_tcb_status": r.QETCBStatus}
	if r.TDXModuleTCBStatus != "" {
		m["tdx_module_tcb_status"] = r.TDXModuleTCBStatus
	}
	return m
}

// Verifier verifies quotes against one collateral store.
type Verifier struct {
	// Roots is the trust anchor for the PCK chain and the collateral issuer chains (IntelRoots in production).
	Roots *x509.CertPool
	Store *Store
	// Accepted are the TCB statuses that pass (for the platform, the TDX module and the quoting enclave alike). Empty:
	// UpToDate only. With UpToDate only, go-tdx-guest's own TCB status check runs as well.
	Accepted map[string]bool
	// Clock gives the attestation time used for certificate and collateral validity (nil: time.Now).
	Clock func() time.Time
}

func (v *Verifier) accepted() map[string]bool {
	if len(v.Accepted) == 0 {
		return map[string]bool{StatusUpToDate: true}
	}
	return v.Accepted
}

func (v *Verifier) strict() bool {
	a := v.accepted()
	return len(a) == 1 && a[StatusUpToDate]
}

// body is the TD quote body fields this package uses, for format 4 and 5 alike.
type body struct {
	teeTcbSvn, mrSeam, tdAttributes, xfam, mrTd, mrConfigID, mrOwner, mrOwnerConfig, reportData []byte
	rtmrs                                                                                       [][]byte
}

func quoteParts(q any) (*body, *pb.Ecdsa256BitQuoteV4AuthData, uint32, error) {
	switch x := q.(type) {
	case *pb.QuoteV4:
		b := x.GetTdQuoteBody()
		return &body{b.GetTeeTcbSvn(), b.GetMrSeam(), b.GetTdAttributes(), b.GetXfam(), b.GetMrTd(), b.GetMrConfigId(),
			b.GetMrOwner(), b.GetMrOwnerConfig(), b.GetReportData(), b.GetRtmrs()}, x.GetSignedData(), x.GetHeader().GetVersion(), nil
	case *pb.QuoteV5:
		b := x.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5()
		if b == nil {
			return nil, nil, 0, errors.New("format 5 quote without a TD quote body")
		}
		return &body{b.GetTeeTcbSvn(), b.GetMrSeam(), b.GetTdAttributes(), b.GetXfam(), b.GetMrTd(), b.GetMrConfigId(),
			b.GetMrOwner(), b.GetMrOwnerConfig(), b.GetReportData(), b.GetRtmrs()}, x.GetSignedData(), x.GetHeader().GetVersion(), nil
	}
	return nil, nil, 0, fmt.Errorf("unsupported quote type %T", q)
}

// extraBytes returns how many bytes follow the quote's signed data and whether any of them is non-zero.
func extraBytes(q any) (int, bool) {
	var extra []byte
	switch x := q.(type) {
	case *pb.QuoteV4:
		extra = x.GetExtraBytes()
	case *pb.QuoteV5:
		extra = x.GetExtraBytes()
	}
	for _, c := range extra {
		if c != 0 {
			return len(extra), true
		}
	}
	return len(extra), false
}

// Verify checks a raw quote and that its report_data equals expectedReportData (64 bytes).
func (v *Verifier) Verify(raw, expectedReportData []byte) (*Result, error) {
	if len(expectedReportData) != abi.ReportDataSize {
		return nil, fmt.Errorf("expected report_data is %d bytes, want %d", len(expectedReportData), abi.ReportDataSize)
	}
	a, err := v.authenticate(raw)
	if err != nil {
		return nil, err
	}
	return v.appraise(a, expectedReportData)
}

// authed is a quote whose signatures, PCK chain, revocation status and collateral go-tdx-guest has verified.
type authed struct {
	q       any
	b       *body
	sd      *pb.Ecdsa256BitQuoteV4AuthData
	version uint32
	ext     *pcs.PckExtensions
	l       *loaded
	opts    *verify.Options
}

// authenticate runs go-tdx-guest's verification (everything but the policy decisions of appraise).
func (v *Verifier) authenticate(raw []byte) (*authed, error) {
	if len(raw) < MinQuoteSize || len(raw) > MaxQuoteSize {
		return nil, fmt.Errorf("TDX quote is %d bytes (%d-%d)", len(raw), MinQuoteSize, MaxQuoteSize)
	}
	if v.Store == nil || v.Roots == nil {
		return nil, errors.New("TDX verifier has no collateral or no root")
	}
	q, err := abi.QuoteToProto(raw)
	if err != nil {
		return nil, fmt.Errorf("parse TDX quote: %w", err)
	}
	b, sd, version, err := quoteParts(q)
	if err != nil {
		return nil, err
	}
	if n, nz := extraBytes(q); nz {
		return nil, fmt.Errorf("TDX quote: %d bytes after the signed data are not zero padding", n)
	}
	// The FMSPC chooses which stored collateral go-tdx-guest gets; it is read before verification, and go-tdx-guest
	// then checks it against the verified PCK certificate and the TCB info.
	chain, err := verify.ExtractChainFromQuote(q)
	if err != nil {
		return nil, fmt.Errorf("TDX quote PCK chain: %w", err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		return nil, fmt.Errorf("TDX quote PCK certificate: %w", err)
	}
	l, ok := v.Store.byFMSPC[strings.ToLower(ext.FMSPC)]
	if !ok {
		return nil, fmt.Errorf("no Intel collateral for this platform's FMSPC %s (collateral loaded for %v)", strings.ToLower(ext.FMSPC), v.Store.FMSPCs())
	}
	now := time.Now()
	if v.Clock != nil {
		now = v.Clock()
	}
	// Stale collateral fails closed in go-tdx-guest too; this says so in operator terms, with what to do.
	if name, due := l.stale(now); name != "" {
		return nil, fmt.Errorf("Intel collateral for FMSPC %s is not current: %s was due %s (%s); fetch it again "+ //nolint:staticcheck // "Intel" is a name
			"(tdx-collateral fetch) and restart the SPIRE server", l.FMSPC, name, due.UTC().Format(time.RFC3339), l.path)
	}
	opts := &verify.Options{
		GetCollateral:         true, // from the stored bundle (getter), never from the network
		CheckRevocations:      true,
		Getter:                getter{l},
		Now:                   &verify.TimeSet{PckCertChain: now, TcbInfo: now, QeIdentity: now, PckCrl: now, RootCaCrl: now},
		TrustedRoots:          v.Roots,
		DisableTcbStatusCheck: !v.strict(),
	}
	if err := verify.TdxQuote(q, opts); err != nil {
		return nil, fmt.Errorf("TDX quote verification: %w", err)
	}
	return &authed{q, b, sd, version, ext, l, opts}, nil
}

// appraise applies the binding and the policy to an authenticated quote.
func (v *Verifier) appraise(a *authed, expectedReportData []byte) (*Result, error) {
	q, b, sd, version, ext, l, opts := a.q, a.b, a.sd, a.version, a.ext, a.l, a.opts
	if !bytes.Equal(b.reportData, expectedReportData) {
		return nil, fmt.Errorf("TDX report_data does not match the expected binding value (got %s, want %s)",
			hexPrefix(b.reportData), hexPrefix(expectedReportData))
	}
	vopts := &validate.Options{TdQuoteBodyOptions: validate.TdQuoteBodyOptions{
		ReportData: expectedReportData, EnableTdDebugCheck: true, EnableTdMigratableCheck: true}}
	if err := validate.TdxQuote(q, vopts); err != nil {
		return nil, fmt.Errorf("TDX quote fields: %w", err)
	}
	attrs := binary.LittleEndian.Uint64(b.tdAttributes)
	if attrs&AttrDebug != 0 {
		return nil, fmt.Errorf("TD attributes %#x: DEBUG is set (the host can read and change the TD)", attrs)
	}
	if attrs&AttrMigratable != 0 {
		return nil, fmt.Errorf("TD attributes %#x: MIGRATABLE is set", attrs)
	}
	if attrs&AttrSeptVEDisable == 0 {
		return nil, fmt.Errorf("TD attributes %#x: SEPT_VE_DISABLE is clear (the host could inject #VE on private memory accesses)", attrs)
	}
	lv, err := matchLevels(l.tcbInfo.TcbInfo, l.qeID.EnclaveIdentity, ext, b.teeTcbSvn,
		sd.GetCertificationData().GetQeReportCertificationData().GetQeReport().GetIsvSvn())
	if err != nil {
		return nil, fmt.Errorf("TDX TCB: %w", err)
	}
	// Cross-check with go-tdx-guest's own matching (it reports the TDX module's level in place of the platform's when
	// a module identity applies).
	gl, gqe, err := verify.SupportedTcbLevelsFromCollateral(q, opts)
	if err != nil {
		return nil, fmt.Errorf("TDX TCB (go-tdx-guest): %w", err)
	}
	want := lv.platform
	if lv.module != nil {
		want = *lv.module
	}
	if gl.TcbStatus != want.TcbStatus || gqe.TcbStatus != lv.qe.TcbStatus {
		return nil, fmt.Errorf("TDX TCB level matching disagrees with go-tdx-guest (%s/%s vs %s/%s)",
			want.TcbStatus, lv.qe.TcbStatus, gl.TcbStatus, gqe.TcbStatus)
	}
	res := &Result{
		QuoteVersion:            version,
		MRTD:                    hex.EncodeToString(b.mrTd),
		MRConfigID:              hex.EncodeToString(b.mrConfigID),
		MROwner:                 hex.EncodeToString(b.mrOwner),
		MROwnerConfig:           hex.EncodeToString(b.mrOwnerConfig),
		MRSeam:                  hex.EncodeToString(b.mrSeam),
		TDAttributes:            attrs,
		XFAM:                    binary.LittleEndian.Uint64(b.xfam),
		TeeTCBSVN:               hex.EncodeToString(b.teeTcbSvn),
		FMSPC:                   strings.ToLower(ext.FMSPC),
		PPID:                    strings.ToLower(ext.PPID),
		TCBStatus:               string(lv.platform.TcbStatus),
		QETCBStatus:             string(lv.qe.TcbStatus),
		TCBEvaluationDataNumber: l.tcbInfo.TcbInfo.TcbEvaluationDataNumber,
	}
	if len(b.rtmrs) != 4 {
		return nil, fmt.Errorf("TDX quote has %d RTMRs, want 4", len(b.rtmrs))
	}
	for i, r := range b.rtmrs {
		res.RTMRs[i] = hex.EncodeToString(r)
	}
	adv := map[string]bool{}
	for _, l := range []*pcs.TcbLevel{&lv.platform, lv.module, &lv.qe} {
		if l == nil {
			continue
		}
		for _, a := range l.AdvisoryIDs {
			adv[a] = true
		}
	}
	if lv.module != nil {
		res.TDXModuleTCBStatus = string(lv.module.TcbStatus)
	}
	for a := range adv {
		res.AdvisoryIDs = append(res.AdvisoryIDs, a)
	}
	sort.Strings(res.AdvisoryIDs)
	if res.PPID == "" {
		return nil, errors.New("PCK certificate carries no PPID")
	}
	acc := v.accepted()
	names := []string{"tcb_status", "tdx_module_tcb_status", "qe_tcb_status"}
	st := res.Statuses()
	for _, n := range names {
		if s, ok := st[n]; ok && !acc[s] {
			return nil, fmt.Errorf("TDX %s %s is not accepted (allowed_tcb_statuses; advisories %v)", n, s, res.AdvisoryIDs)
		}
	}
	return res, nil
}

// hexPrefix shows a binding value in a refusal: its first 8 bytes in hex, "…" when there are more.
func hexPrefix(b []byte) string {
	if len(b) > 8 {
		return hex.EncodeToString(b[:8]) + "…"
	}
	return hex.EncodeToString(b)
}
