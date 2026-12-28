package crosscheck

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/agent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuagent"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/gpuserver"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/pluginconf"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/server"
	"github.com/sch0tten/spire-nvidia-gpu-attestor/internal/tdxagent"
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
	agentConfigs := map[string]func() any{
		server.PluginName:    func() any { return new(agent.Config) },
		tdxserver.PluginName: func() any { return new(tdxagent.Config) },
		gpuserver.PluginName: func() any { return new(gpuagent.Config) },
	}
	fence := regexp.MustCompile("(?s)```hcl\n(.*?)```")
	attestor := regexp.MustCompile(`NodeAttestor\s+"([a-z_]+)"`)
	agentCmd := regexp.MustCompile(`plugin_cmd\s*=\s*"[^"]*-agent"`)
	readmeSeen := map[string]bool{}
	agentSeen := false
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
			// an example whose plugin_cmd is an agent binary is that attestor's agent configuration
			if agentCmd.MatchString(block) {
				mk, ok := agentConfigs[name]
				if !ok {
					t.Errorf("%s: example for unknown agent attestor %q", doc, name)
					continue
				}
				body, ok := pluginData(block)
				if !ok {
					t.Errorf("%s: %s agent example has no plugin_data { … } block", doc, name)
					continue
				}
				if _, err := pluginconf.DecodeKeys(body, mk()); err != nil {
					t.Errorf("%s: %s agent example plugin_data does not parse: %v\n%s", doc, name, err, body)
				}
				agentSeen = true
				continue
			}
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
	if !agentSeen {
		t.Error("docs/OPERATIONS.md has no ```hcl example of an agent configuration (gpu_ocsp)")
	}
}

// The settings tables of docs/OPERATIONS.md name every key the server and agent configurations accept, and no other:
// a key added to a Config without a row, or a row for a key that no Config has, fails here.
func TestDocSettingsTablesAreComplete(t *testing.T) {
	raw, err := os.ReadFile("../../docs/OPERATIONS.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "### Settings")
	end := strings.Index(doc, "## Revocation")
	if start < 0 || end < start {
		t.Fatal("docs/OPERATIONS.md: no Settings section before Revocation")
	}
	documented := map[string]bool{}
	key := regexp.MustCompile("`([a-z0-9_]+)`")
	for _, line := range strings.Split(doc[start:end], "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		// the first cell lists one or more keys; "allowed_rtmr0 … allowed_rtmr3" stands for the four
		cell, _, _ := strings.Cut(line[2:], "|")
		for _, m := range key.FindAllStringSubmatch(cell, -1) {
			documented[m[1]] = true
		}
		if strings.Contains(cell, "allowed_rtmr0") {
			documented["allowed_rtmr1"], documented["allowed_rtmr2"] = true, true
		}
	}
	accepted := map[string]bool{}
	for _, c := range []any{server.Config{}, tdxserver.Config{}, gpuserver.Config{}, agent.Config{}, tdxagent.Config{}, gpuagent.Config{}} {
		ty := reflect.TypeOf(c)
		for i := 0; i < ty.NumField(); i++ {
			if name, _, _ := strings.Cut(ty.Field(i).Tag.Get("hcl"), ","); name != "" {
				accepted[name] = true
			}
		}
	}
	if len(accepted) < 30 || len(documented) < 30 {
		t.Fatalf("%d keys accepted and %d documented: the tables or the Config types were not read", len(accepted), len(documented))
	}
	for k := range accepted {
		if !documented[k] {
			t.Errorf("configuration key %q has no row in the settings tables of docs/OPERATIONS.md", k)
		}
	}
	for k := range documented {
		if !accepted[k] {
			t.Errorf("docs/OPERATIONS.md documents the setting %q, which no plugin accepts", k)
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
