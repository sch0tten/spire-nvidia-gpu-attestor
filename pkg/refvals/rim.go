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

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/jsonstrict"
)

// RIMServiceURL is NVIDIA's public RIM service; GET <url>/<rim id> returns one RIM as JSON.
const RIMServiceURL = "https://rim.attestation.nvidia.com/v1/rim"

// MaxRIMSize bounds one RIM-service document (a GB202 driver RIM is ~27 KB).
const MaxRIMSize = 1 << 20

// FromRIM converts one NVIDIA RIM-service document ({"id", "rim": base64 SWID XML, "sha256"}) into a vendor value:
// every active Payload Resource, all its Hash alternatives, keyed by SPDM block index (Resource index + 1).
//
// It fails closed on the shapes it does not understand: the document's keys must be unique, the sha256 field must be
// present and match the decoded XML, there must be one Payload holding only Resource elements (none elsewhere), each
// type="Measurement" with active="True" or "False" and no attribute given twice. It
// does NOT verify the RIM's XML signature: the
// values are as trustworthy as the channel they came over (TLS to NVIDIA's service, or a file the operator verified,
// e.g. with NVIDIA's own tools). The plugin never ships RIM content; operators fetch it from NVIDIA.
func FromRIM(doc []byte) (id string, v Value, err error) {
	if len(doc) > MaxRIMSize {
		return "", nil, fmt.Errorf("RIM document is %d bytes, limit %d", len(doc), MaxRIMSize)
	}
	var d struct {
		ID     string `json:"id"`
		RIM    string `json:"rim"`
		SHA256 string `json:"sha256"`
	}
	if err := jsonstrict.CheckKeys(doc, nil); err != nil {
		return "", nil, fmt.Errorf("RIM document: %w", err)
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return "", nil, fmt.Errorf("RIM document: %w", err)
	}
	if d.ID == "" || d.RIM == "" || d.SHA256 == "" {
		return "", nil, errors.New("RIM document needs id, rim and sha256")
	}
	x, err := base64.StdEncoding.DecodeString(d.RIM)
	if err != nil {
		return "", nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	sum := sha256.Sum256(x)
	if !strings.EqualFold(d.SHA256, hex.EncodeToString(sum[:])) {
		return "", nil, fmt.Errorf("RIM %s: sha256 field does not match the decoded RIM", d.ID)
	}
	var swid struct {
		Payload struct {
			Resources []struct {
				Attrs []xml.Attr `xml:",any,attr"`
			} `xml:"Resource"`
		} `xml:"Payload"`
	}
	if err := xml.Unmarshal(x, &swid); err != nil {
		return "", nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	// The struct decode above silently skips what it does not map; refuse those shapes instead (fewer enforced blocks
	// is the unsafe direction): exactly one Payload, only Resource elements directly in it, no Resource anywhere else,
	// and no attribute given twice on a Resource (also not under two namespace prefixes).
	if err := checkRIMShape(x, len(swid.Payload.Resources)); err != nil {
		return "", nil, fmt.Errorf("RIM %s: %w", d.ID, err)
	}
	v = Value{}
	for _, r := range swid.Payload.Resources {
		attrs := map[string]string{}
		var digests []string
		for _, a := range r.Attrs {
			attrs[a.Name.Local] = a.Value
			if strings.HasPrefix(a.Name.Local, "Hash") {
				if !isDigestHex(a.Value) {
					return "", nil, fmt.Errorf("RIM %s: %q is not a hex digest", d.ID, a.Value)
				}
				digests = append(digests, strings.ToLower(a.Value))
			}
		}
		if attrs["type"] != "Measurement" {
			return "", nil, fmt.Errorf("RIM %s: resource of type %q (only Measurement is understood)", d.ID, attrs["type"])
		}
		switch attrs["active"] {
		case "True":
		case "False":
			continue
		default:
			return "", nil, fmt.Errorf("RIM %s: resource %q has active=%q (want True or False)", d.ID, attrs["index"], attrs["active"])
		}
		idx, err := strconv.Atoi(attrs["index"])
		if err != nil || idx < 0 || idx > 253 {
			return "", nil, fmt.Errorf("RIM %s: resource index %q", d.ID, attrs["index"])
		}
		if len(digests) == 0 {
			return "", nil, fmt.Errorf("RIM %s: resource %d has no digest", d.ID, idx)
		}
		if _, dup := v[idx+1]; dup {
			return "", nil, fmt.Errorf("RIM %s: resource %d defined twice", d.ID, idx)
		}
		sort.Strings(digests)
		v[idx+1] = slices.Compact(digests)
	}
	if len(v) == 0 {
		return "", nil, fmt.Errorf("RIM %s: no active measurement", d.ID)
	}
	return d.ID, v, nil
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

// FetchRIM downloads one RIM-service document from NVIDIA (base = RIMServiceURL unless testing).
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
