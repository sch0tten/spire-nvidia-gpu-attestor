package tdx

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/go-tdx-guest/pcs"
)

// TCB statuses as Intel's TCB info and QE identity name them.
const (
	StatusUpToDate                          = string(pcs.TcbComponentStatusUpToDate)
	StatusSWHardeningNeeded                 = string(pcs.TcbComponentStatusSwHardeningNeeded)
	StatusConfigurationNeeded               = string(pcs.TcbComponentStatusConfigurationNeeded)
	StatusConfigurationAndSWHardeningNeeded = string(pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded)
	StatusOutOfDate                         = string(pcs.TcbComponentStatusOutOfDate)
	StatusOutOfDateConfigurationNeeded      = string(pcs.TcbComponentStatusOutOfDateConfigurationNeeded)
	StatusRevoked                           = string(pcs.TcbComponentStatusRevoked)
)

// AcceptableStatuses are the statuses an operator may accept (Revoked never).
var AcceptableStatuses = []string{
	StatusUpToDate, StatusSWHardeningNeeded, StatusConfigurationNeeded, StatusConfigurationAndSWHardeningNeeded,
	StatusOutOfDate, StatusOutOfDateConfigurationNeeded,
}

// CheckAcceptable refuses a status an operator may not accept: Revoked, or a name that is not one of Intel's
// (AcceptableStatuses). The server's allowed_tcb_statuses and tdx-collateral verify -allow-status use it.
func CheckAcceptable(s string) error {
	if s == StatusRevoked {
		return errors.New("the status Revoked can never be accepted")
	}
	for _, a := range AcceptableStatuses {
		if a == s {
			return nil
		}
	}
	return fmt.Errorf("unknown status %q (want any of %v)", s, AcceptableStatuses)
}

// levels are the TCB levels that apply to one quote: the platform's (TCB info tcbLevels, matched with the PCK
// certificate's SGX TCB components and PCESVN and the quote's TEE_TCB_SVN), the TDX module's (tdxModuleIdentities,
// only when TEE_TCB_SVN[1], the module's major version, is non-zero) and the quoting enclave's (QE identity).
type levels struct {
	platform pcs.TcbLevel
	module   *pcs.TcbLevel
	qe       pcs.TcbLevel
}

// matchLevels follows Intel's TCB level matching as go-tdx-guest implements it (verify.getMatchingTcbLevel,
// getMatchingTdxModuleTcbLevel, readQeTcbStatus): levels are sorted newest first, and the first one the platform meets
// or exceeds is its level. Mirrored here, not imported, because go-tdx-guest returns only the TDX module's level when
// there is one and drops the platform's; Verify cross-checks the two (verify.SupportedTcbLevelsFromCollateral).
func matchLevels(info pcs.TcbInfo, qeID pcs.EnclaveIdentity, ext *pcs.PckExtensions, teeTcbSvn []byte, qeIsvSvn uint32) (*levels, error) {
	if len(teeTcbSvn) != 16 {
		return nil, fmt.Errorf("TEE_TCB_SVN is %d bytes, want 16", len(teeTcbSvn))
	}
	if len(ext.TCB.CPUSvnComponents) != 16 {
		return nil, fmt.Errorf("PCK certificate has %d SGX TCB components, want 16", len(ext.TCB.CPUSvnComponents))
	}
	out := &levels{}
	found := false
	for _, l := range info.TcbLevels {
		if platformMeets(l, ext, teeTcbSvn) {
			out.platform, found = l, true
			break
		}
	}
	if !found {
		return nil, errors.New("no TCB level of the TCB info matches this platform (PCK SGX components, PCESVN, TEE_TCB_SVN)")
	}
	if teeTcbSvn[1] > 0 {
		id := "TDX_" + hex.EncodeToString(teeTcbSvn[1:2])
		var mod *pcs.TdxModuleIdentity
		for i := range info.TdxModuleIdentities {
			if info.TdxModuleIdentities[i].ID == id {
				mod = &info.TdxModuleIdentities[i]
				break
			}
		}
		if mod == nil {
			return nil, fmt.Errorf("the TCB info has no TDX module identity %s", id)
		}
		for i := range mod.TcbLevels {
			if uint32(teeTcbSvn[0]) >= mod.TcbLevels[i].Tcb.Isvsvn {
				l := mod.TcbLevels[i]
				out.module = &l
				break
			}
		}
		if out.module == nil {
			return nil, fmt.Errorf("no TCB level of TDX module identity %s matches its SVN %d", id, teeTcbSvn[0])
		}
	}
	found = false
	for _, l := range qeID.TcbLevels {
		if l.Tcb.Isvsvn <= qeIsvSvn {
			out.qe, found = l, true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no TCB level of the QE identity matches the quoting enclave's ISVSVN %d", qeIsvSvn)
	}
	return out, nil
}

func platformMeets(l pcs.TcbLevel, ext *pcs.PckExtensions, teeTcbSvn []byte) bool {
	if len(l.Tcb.SgxTcbcomponents) != 16 || len(l.Tcb.TdxTcbcomponents) != 16 {
		return false
	}
	for i, c := range l.Tcb.SgxTcbcomponents {
		if ext.TCB.CPUSvnComponents[i] < c.Svn {
			return false
		}
	}
	if ext.TCB.PCESvn < l.Tcb.Pcesvn {
		return false
	}
	// With a TDX module of major version > 0, components 0 and 1 (module SVN and version) are judged by the module
	// identity instead (Intel's algorithm; go-tdx-guest isTdxTcbSvnHigherOrEqual).
	start := 0
	if teeTcbSvn[1] > 0 {
		start = 2
	}
	for i := start; i < 16; i++ {
		if teeTcbSvn[i] < l.Tcb.TdxTcbcomponents[i].Svn {
			return false
		}
	}
	return true
}
