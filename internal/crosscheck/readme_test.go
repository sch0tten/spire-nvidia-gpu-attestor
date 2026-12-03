package crosscheck

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuserver"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/pluginconf"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/server"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxserver"
)

// The example server configurations in docs/OPERATIONS.md and DESIGN must use the plugins' real keys with the right types:
// every ```hcl block's NodeAttestor "<name>" plugin_data is decoded strictly (pluginconf: unknown, repeated or
// wrongly typed keys are errors) into that attestor's Config. Placeholders such as "<launch measurement>" are strings,
// so only the keys and types are checked here, not the values.
func TestDocExampleConfigsParse(t *testing.T) {
	configs := map[string]func() any{
		server.PluginName:    func() any { return new(server.Config) },
		tdxserver.PluginName: func() any { return new(tdxserver.Config) },
		gpuserver.PluginName: func() any { return new(gpuserver.Config) },
	}
	fence := regexp.MustCompile("(?s)```hcl\n(.*?)```")
	attestor := regexp.MustCompile(`NodeAttestor\s+"([a-z_]+)"`)
	readmeSeen := map[string]bool{}
	for _, doc := range []string{"../../docs/OPERATIONS.md", "../../docs/DESIGN.md"} {
		raw, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fence.FindAllStringSubmatch(string(raw), -1) {
			block := m[1]
			am := attestor.FindStringSubmatch(block)
			if am == nil {
				continue
			}
			name := am[1]
			mk, ok := configs[name]
			if !ok {
				t.Errorf("%s: example for unknown server attestor %q", doc, name)
				continue
			}
			body, ok := pluginData(block)
			if !ok {
				t.Errorf("%s: %s example has no plugin_data { … } block", doc, name)
				continue
			}
			if _, err := pluginconf.DecodeKeys(body, mk()); err != nil {
				t.Errorf("%s: %s example plugin_data does not parse: %v\n%s", doc, name, err, body)
			}
			if doc == "../../docs/OPERATIONS.md" {
				readmeSeen[name] = true
			}
		}
	}
	for name := range configs {
		if !readmeSeen[name] {
			t.Errorf("docs/OPERATIONS.md has no ```hcl example for %s", name)
		}
	}
}

// pluginData returns the text between the braces of the first `plugin_data {` in block (HCL comments may contain
// braces of their own; the examples' comments do not).
func pluginData(block string) (string, bool) {
	i := strings.Index(block, "plugin_data")
	if i < 0 {
		return "", false
	}
	open := strings.Index(block[i:], "{")
	if open < 0 {
		return "", false
	}
	start := i + open + 1
	depth := 1
	for j := start; j < len(block); j++ {
		switch block[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return block[start:j], true
			}
		}
	}
	return "", false
}
