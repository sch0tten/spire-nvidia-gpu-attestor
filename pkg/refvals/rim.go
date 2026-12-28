package refvals

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
)

// RIMServiceURL is NVIDIA's public RIM service; GET <url>/<rim id> returns one RIM as JSON.
const RIMServiceURL = "https://rim.attestation.nvidia.com/v1/rim"

// MaxRIMSize bounds one RIM-service document (a GB202 driver RIM is ~27 KB).
const MaxRIMSize = 1 << 20

// NS3OpaqueDataURI is the XML namespace of the minSvn and includeInResult attributes of opaque-data records (the
// SDK's RimDocument::NS3_OPAQUE_DATA_URI).
const NS3OpaqueDataURI = "https://docs.nvidia.com/attestation/specs/latest/opaque-data.html"

const opaqueRIMIndexMax = OpaqueRIMIndexBase + 0xFFFF

var digits = regexp.MustCompile(`^[0-9]+$`)

// RIM is one converted NVIDIA RIM: its id, the digests of its measurement resources and its min-SVN records.
type RIM struct {
	ID     string
	Value  Value
	MinSVN []MinSVNRecord
}

// FromRIM is ConvertRIM for callers that keep digests only: it refuses a RIM with min-SVN records rather than drop
// them.
func FromRIM(doc []byte) (id string, v Value, err error) {
	r, err := ConvertRIM(doc)
	if err != nil {
		return "", nil, err
	}
	if len(r.MinSVN) > 0 {
		return "", nil, fmt.Errorf("RIM %s has %d min-SVN record(s): convert it with ConvertRIM, which keeps them", r.ID, len(r.MinSVN))
	}
	return r.ID, r.Value, nil
}

// ConvertRIM converts one NVIDIA RIM-service document ({"id", "rim": base64 SWID XML, "sha256"}) into a vendor value:
// every active Payload Resource with an index below 0x1000, all its Hash alternatives, keyed by SPDM block index
// (Resource index + 1); and every active opaque-data record (index 0x1000 to 0x1000 + 0xFFFF) as a min-SVN record for
// field index - 0x1000, with NVIDIA's SDK rules (minsvn.go): ns3:minSvn required, a decimal u64; name required;
// ns3:includeInResult optional; an index above the range is an error even on an inactive record.
//
// It fails closed on the shapes it does not understand: the document's keys must be unique, the sha256 field must be
// present and match the decoded XML, there must be one Payload holding only Resource elements (none elsewhere), each
// type="Measurement" with active="True" or "False" and no attribute given twice. On opaque-data records it is stricter
// than the SDK: a Hash attribute is refused even next to a minSvn (the SDK ignores it there), minSvn must be plain
// digits (the SDK's strtoull also takes a sign or leading blanks), includeInResult must be True or False and in the
// ns3 namespace, the name must be 1-64 of A-Za-z0-9_.- (it becomes part of a selector), and a field type or name
// given twice in one RIM is refused.
//
// It does NOT verify the RIM's XML signature: the values are as trustworthy as the channel they came over (TLS to
// NVIDIA's service, or a file the operator verified, e.g. with NVIDIA's own tools). The plugin never ships RIM
// content; operators fetch it from NVIDIA.
func ConvertRIM(doc []byte) (RIM, error) {
	id, v, recs, err := convertRIM(doc)
	if err != nil {
		return RIM{}, err
	}
	return RIM{ID: id, Value: v, MinSVN: recs}, nil
}

func convertRIM(doc []byte) (id string, v Value, recs []MinSVNRecord, err error) {
	if len(doc) > MaxRIMSize {
		return "", nil, nil, fmt.Errorf("RIM document is %d bytes, limit %d", len(doc), MaxRIMSize)
	}
	var d struct {
		ID     string `json:"id"`
		RIM    string `json:"rim"`
		SHA256 string `json:"sha256"`
	}
	if err := jsonstrict.CheckKeys(doc, nil); err != nil {
		return "", nil, nil, fmt.Errorf("RIM document: %w", err)
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return "", nil, nil, fmt.Errorf("RIM document: %w", err)
	}
	if d.ID == "" || d.RIM == "" || d.SHA256 == "" {
		return "", nil, nil, errors.New("RIM document needs id, rim and sha256")
	}
	x, err := base64.StdEncoding.DecodeString(d.RIM)
	if err != nil {
		return "", nil, nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	sum := sha256.Sum256(x)
	if !strings.EqualFold(d.SHA256, hex.EncodeToString(sum[:])) {
		return "", nil, nil, fmt.Errorf("RIM %s: sha256 field does not match the decoded RIM", d.ID)
	}
	var swid struct {
		Payload struct {
			Resources []struct {
				Attrs []xml.Attr `xml:",any,attr"`
			} `xml:"Resource"`
		} `xml:"Payload"`
	}
	if err := xml.Unmarshal(x, &swid); err != nil {
		return "", nil, nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	// The struct decode above silently skips what it does not map; refuse those shapes instead (fewer enforced blocks
	// is the unsafe direction): exactly one Payload, only Resource elements directly in it, no Resource anywhere else,
	// and no attribute given twice on a Resource (also not under two namespace prefixes).
	if err := checkRIMShape(x, len(swid.Payload.Resources)); err != nil {
		return "", nil, nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	v = Value{}
	for _, r := range swid.Payload.Resources {
		attrs := map[string]string{}
		named := map[string]xml.Attr{}
		var digests []string
		for _, a := range r.Attrs {
			attrs[a.Name.Local] = a.Value
			named[a.Name.Local] = a
			if strings.HasPrefix(a.Name.Local, "Hash") {
				if !isDigestHex(a.Value) {
					return "", nil, nil, fmt.Errorf("RIM %s: %q is not a hex digest", d.ID, a.Value)
				}
				digests = append(digests, strings.ToLower(a.Value))
			}
		}
		if attrs["type"] != "Measurement" {
			return "", nil, nil, fmt.Errorf("RIM %s: resource of type %q (only Measurement is understood)", d.ID, attrs["type"])
		}
		if idx, err := strconv.Atoi(attrs["index"]); err == nil && idx >= OpaqueRIMIndexBase {
			rec, active, err := opaqueRecord(idx, named, len(digests))
			if err != nil {
				return "", nil, nil, fmt.Errorf("RIM %s: %w", d.ID, err)
			}
			if active {
				recs = append(recs, rec)
			}
			continue
		}
		switch attrs["active"] {
		case "True":
		case "False":
			continue
		default:
			return "", nil, nil, fmt.Errorf("RIM %s: resource %q has active=%q (want True or False)", d.ID, attrs["index"], attrs["active"])
		}
		idx, err := strconv.Atoi(attrs["index"])
		if err != nil || idx < 0 || idx > 253 {
			return "", nil, nil, fmt.Errorf("RIM %s: resource index %q", d.ID, attrs["index"])
		}
		if len(digests) == 0 {
			return "", nil, nil, fmt.Errorf("RIM %s: resource %d has no digest", d.ID, idx)
		}
		if _, dup := v[idx+1]; dup {
			return "", nil, nil, fmt.Errorf("RIM %s: resource %d defined twice", d.ID, idx)
		}
		sort.Strings(digests)
		v[idx+1] = slices.Compact(digests)
	}
	if len(v) == 0 {
		return "", nil, nil, fmt.Errorf("RIM %s: no active measurement", d.ID)
	}
	if err := checkRecords(recs); err != nil {
		return "", nil, nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	sortRecords(recs)
	return d.ID, v, recs, nil
}

// opaqueRecord reads one opaque-data Resource (index >= 0x1000); active is false for active="False" (skipped, as by
// the SDK, whatever else it carries).
func opaqueRecord(idx int, attrs map[string]xml.Attr, hashes int) (rec MinSVNRecord, active bool, err error) {
	if idx > opaqueRIMIndexMax {
		return rec, false, fmt.Errorf("opaque-data resource index %d is above %d", idx, opaqueRIMIndexMax)
	}
	switch attrs["active"].Value {
	case "True":
	case "False":
		return rec, false, nil
	default:
		return rec, false, fmt.Errorf("opaque-data resource %d has active=%q (want True or False)", idx, attrs["active"].Value)
	}
	if hashes > 0 {
		return rec, false, fmt.Errorf("opaque-data resource %d has a Hash attribute: a digest is not valid on an opaque-data "+
			"record (ns3:minSvn is)", idx)
	}
	ms, ok := attrs["minSvn"]
	switch {
	case !ok:
		return rec, false, fmt.Errorf("opaque-data resource %d lacks ns3:minSvn", idx)
	case ms.Name.Space != NS3OpaqueDataURI:
		return rec, false, fmt.Errorf("opaque-data resource %d: minSvn is in namespace %q, not %s", idx, ms.Name.Space, NS3OpaqueDataURI)
	}
	if !digits.MatchString(ms.Value) {
		return rec, false, fmt.Errorf("opaque-data resource %d: minSvn %q is not a decimal integer", idx, ms.Value)
	}
	if rec.MinSVN, err = strconv.ParseUint(ms.Value, 10, 64); err != nil {
		return rec, false, fmt.Errorf("opaque-data resource %d: minSvn %q: %w", idx, ms.Value, err)
	}
	name, ok := attrs["name"]
	if !ok {
		return rec, false, fmt.Errorf("opaque-data resource %d lacks a name", idx)
	}
	rec.Name = name.Value
	if inc, ok := attrs["includeInResult"]; ok {
		if inc.Name.Space != NS3OpaqueDataURI || (inc.Value != "True" && inc.Value != "False") {
			return rec, false, fmt.Errorf("opaque-data resource %d: includeInResult %q (namespace %q): want ns3 True or False",
				idx, inc.Value, inc.Name.Space)
		}
		rec.IncludeInResult = inc.Value == "True"
	}
	rec.TypeID = uint16(idx - OpaqueRIMIndexBase) //nolint:gosec // 0x1000 <= idx <= 0x1000 + 0xFFFF, checked above
	return rec, true, nil
}

// Marshal encodes a store in the JSON layout Load reads.
func (s Store) Marshal() ([]byte, error) {
	m := map[string]map[string][]string{}
	for id, v := range s {
		m[id] = map[string][]string{}
		for idx, ds := range v {
			m[id][strconv.Itoa(idx)] = ds
		}
	}
	return json.MarshalIndent(m, "", " ")
}

// ErrRIMNotFound means NVIDIA's service has no RIM for the id (e.g. a VBIOS NVIDIA publishes none for).
var ErrRIMNotFound = errors.New("RIM not found")

// RIMClient returns the HTTP client the tools use for NVIDIA's RIM service: a timeout for the whole exchange, and
// redirects followed only over HTTPS to the host first asked. The RIM's XML signature is not verified (docs/DESIGN.md
// §1), so the TLS channel to NVIDIA's host is all that authenticates a fetched RIM; Go's default policy follows a
// redirect to any host and to plain HTTP, which would move that trust to wherever the redirect points.
func RIMClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: sameHostHTTPS}
}

func sameHostHTTPS(req *http.Request, via []*http.Request) error {
	if len(via) > 3 {
		return errors.New("stopped after 3 redirects")
	}
	if first := via[0].URL; req.URL.Scheme != "https" || req.URL.Host != first.Host {
		return fmt.Errorf("refusing a redirect from %s to %s://%s: only HTTPS redirects on the same host are followed",
			first.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// FetchRIM downloads one RIM-service document from NVIDIA (base = RIMServiceURL unless testing). Use RIMClient for c.
func FetchRIM(ctx context.Context, c *http.Client, base, id string) ([]byte, error) {
	if !rimID.MatchString(id) {
		return nil, fmt.Errorf("invalid RIM id %q", id)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+id, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxRIMSize+1))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s: %w", id, ErrRIMNotFound)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: HTTP %d", id, resp.StatusCode)
	case len(body) > MaxRIMSize:
		return nil, fmt.Errorf("%s: response over %d bytes", id, MaxRIMSize)
	}
	return body, nil
}

var rimID = regexp.MustCompile(`^NV_[A-Za-z0-9_.-]{1,120}$`)

func checkRIMShape(x []byte, parsed int) error {
	dec := xml.NewDecoder(bytes.NewReader(x))
	var stack []string
	payloads, resources := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			switch {
			case t.Name.Local == "Payload":
				payloads++
			case parent == "Payload" && t.Name.Local != "Resource":
				return fmt.Errorf("element %q inside Payload (only Resource is understood)", t.Name.Local)
			}
			if t.Name.Local == "Resource" {
				resources++
				if parent != "Payload" {
					return fmt.Errorf("a Resource element outside Payload (in %q)", parent)
				}
				seen := map[string]bool{}
				for _, a := range t.Attr {
					if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
						continue
					}
					if seen[a.Name.Local] {
						return fmt.Errorf("a Resource attribute %q is given twice", a.Name.Local)
					}
					seen[a.Name.Local] = true
				}
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if payloads != 1 {
		return fmt.Errorf("%d Payload elements, want 1", payloads)
	}
	if resources != parsed {
		return fmt.Errorf("%d Resource elements, %d understood", resources, parsed)
	}
	return nil
}
