package tdx

// Test-only access to the stages of Verify, so the Intel-signed sample (which go-tdx-guest's own tests also show
// does not reach a TCB level, and whose TD has SEPT_VE_DISABLE clear) can show which stages it passes.

// Authenticate runs only go-tdx-guest's verification of the quote and the collateral.
func (v *Verifier) Authenticate(raw []byte) error {
	_, err := v.authenticate(raw)
	return err
}

// Levels runs authenticate, then this package's TCB level matching, and returns the platform and QE statuses.
func (v *Verifier) Levels(raw []byte) (platform, qe string, err error) {
	a, err := v.authenticate(raw)
	if err != nil {
		return "", "", err
	}
	lv, err := matchLevels(a.l.tcbInfo.TcbInfo, a.l.qeID.EnclaveIdentity, a.ext, a.b.teeTcbSvn,
		a.sd.GetCertificationData().GetQeReportCertificationData().GetQeReport().GetIsvSvn())
	if err != nil {
		return "", "", err
	}
	return string(lv.platform.TcbStatus), string(lv.qe.TcbStatus), nil
}
