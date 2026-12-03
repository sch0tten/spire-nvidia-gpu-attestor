package version

import (
	"runtime/debug"
	"testing"
)

func TestGet(t *testing.T) {
	bi := func(v string, s ...debug.BuildSetting) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: v}, Settings: s}, true
		}
	}
	none := func() (*debug.BuildInfo, bool) { return nil, false }
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "abc123"}
	dirty := debug.BuildSetting{Key: "vcs.modified", Value: "true"}
	clean := debug.BuildSetting{Key: "vcs.modified", Value: "false"}
	for _, tc := range []struct {
		name, v, c string
		read       func() (*debug.BuildInfo, bool)
		want       Info
	}{
		{"ldflags win", "v0.2.0", "deadbeef", bi("v9.9.9", rev), Info{"v0.2.0", "deadbeef"}},
		{"go install @version", "", "", bi("v0.2.0"), Info{"v0.2.0", "unknown"}},
		{"checkout build", "", "", bi("(devel)", rev, clean), Info{"devel", "abc123"}},
		{"dirty checkout", "", "", bi("(devel)", rev, dirty), Info{"devel", "abc123+dirty"}},
		{"version only by ldflags", "v0.2.0", "", bi("(devel)", rev), Info{"v0.2.0", "abc123"}},
		{"nothing", "", "", none, Info{"devel", "unknown"}},
	} {
		if got := get(tc.v, tc.c, tc.read); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if s := (Info{"v0.2.0", "abc"}).String(); s != "v0.2.0 (commit abc)" {
		t.Error(s)
	}
}

func TestAsked(t *testing.T) {
	for _, args := range [][]string{{"x"}, {"x", "fetch"}, {"x", "-version", "y"}, {"x", "version"}} {
		if Asked("x", args) {
			t.Errorf("%v: asked", args)
		}
	}
	if !Asked("x", []string{"x", "-version"}) || !Asked("x", []string{"x", "--version"}) {
		t.Error("-version not seen")
	}
}
