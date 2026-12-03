// Package version reports the release and commit a binary was built from, for -version on every binary and the
// plugins' first log line. Release builds set both with -ldflags (scripts/build-linux.sh, the Makefile: VERSION file,
// git commit):
//
//	-X github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version.version=v0.2.0
//	-X github.com/sch0tten/spire-nvidia-gpu-attestor/internal/version.commit=<git commit>
//
// Without them it falls back to the module build information (go install …@v0.2.0 gives the version; a build in a
// git checkout gives vcs.revision, "+dirty" when vcs.modified) and otherwise says "devel" / "unknown".
package version

import (
	"fmt"
	"os"
	"runtime/debug"
)

// Set by -ldflags -X.
var (
	version string
	commit  string
)

// Info is what a binary reports about its build.
type Info struct {
	Version string // release, e.g. v0.2.0; "devel" when unknown
	Commit  string // git commit; "unknown" when unknown
}

// String is "v0.2.0 (commit 0123abcd…)".
func (i Info) String() string { return i.Version + " (commit " + i.Commit + ")" }

// Get returns the build's version and commit.
func Get() Info { return get(version, commit, debug.ReadBuildInfo) }

func get(v, c string, read func() (*debug.BuildInfo, bool)) Info {
	if v == "" || c == "" {
		if bi, ok := read(); ok {
			if v == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
				v = bi.Main.Version
			}
			if c == "" {
				var rev, modified string
				for _, s := range bi.Settings {
					switch s.Key {
					case "vcs.revision":
						rev = s.Value
					case "vcs.modified":
						modified = s.Value
					}
				}
				if rev != "" && modified == "true" {
					rev += "+dirty"
				}
				c = rev
			}
		}
	}
	if v == "" {
		v = "devel"
	}
	if c == "" {
		c = "unknown"
	}
	return Info{v, c}
}

// Asked reports whether args (os.Args) are exactly `<binary> -version` (or --version); if so it prints
// "<name> <version> (commit <commit>)" on stdout. The plugin binaries and the CLIs call it first.
func Asked(name string, args []string) bool {
	if len(args) != 2 || (args[1] != "-version" && args[1] != "--version") {
		return false
	}
	fmt.Fprintln(os.Stdout, name, Get())
	return true
}

// LogArgs are the key-value pairs of the plugins' startup log line.
func LogArgs(plugin string) []any {
	i := Get()
	return []any{"plugin", plugin, "version", i.Version, "commit", i.Commit}
}
