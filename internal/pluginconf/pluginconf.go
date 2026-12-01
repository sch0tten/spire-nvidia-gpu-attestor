// Package pluginconf decodes a plugin's HCL configuration strictly:
//
//   - a key the plugin does not know is an error, so a misspelt setting (e.g. "allowed_snp_measurement") fails at
//     load time instead of being ignored;
//   - a key given twice is an error (HCL would merge lists and let the last scalar win, so an appended line could
//     silently widen a policy);
//   - a value must have the field's own type: a quoted number for an int, a string for a bool, a scalar for a list
//     are errors (HCL would convert them);
//   - a panic inside hashicorp/hcl (v1 panics on some malformed input) is returned as an error, so Configure and
//     Validate answer with a message instead of crashing the plugin;
//   - text over MaxSize is refused before parsing: hcl's parser is recursive, and deep enough nesting (megabytes of
//     it) overflows the stack, which Go treats as fatal and recover() cannot catch.
package pluginconf

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/hashicorp/hcl/hcl/token"
)

// MaxSize bounds plugin_data. A real configuration is a few hundred bytes; 64 KiB allows at most ~16,000 levels of
// nesting, far below what overflows the parser's stack (about a million, found by the recheck).
const MaxSize = 64 << 10

// Decode parses text into dst (a pointer to a struct with `hcl:"name"` tags).
func Decode(text string, dst any) error {
	_, err := DecodeKeys(text, dst)
	return err
}

// DecodeKeys is Decode that also returns the keys present in text, so callers can tell "absent" from "present but
// empty" (an empty list decodes to the same nil slice as a missing one).
func DecodeKeys(text string, dst any) (present map[string]bool, err error) {
	if len(text) > MaxSize {
		return nil, fmt.Errorf("configuration is %d bytes, limit %d", len(text), MaxSize)
	}
	defer func() {
		if r := recover(); r != nil {
			present, err = nil, fmt.Errorf("malformed configuration (the HCL parser failed: %v)", r)
		}
	}()
	file, err := hcl.Parse(text)
	if err != nil {
		return nil, err
	}
	fields := map[string]reflect.Type{}
	t := reflect.TypeOf(dst).Elem()
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("hcl"), ","); name != "" {
			fields[name] = t.Field(i).Type
		}
	}
	list, ok := file.Node.(*ast.ObjectList)
	if !ok {
		return nil, fmt.Errorf("configuration is not a list of settings")
	}
	var unknown, problems []string
	seen := map[string]bool{}
	for _, item := range list.Items {
		if len(item.Keys) != 1 {
			problems = append(problems, fmt.Sprintf("%q is a block; only key = value settings are allowed", keyOf(item)))
			continue
		}
		k := keyOf(item)
		ft, known := fields[k]
		if !known {
			unknown = append(unknown, fmt.Sprintf("%q", k))
			continue
		}
		if seen[k] {
			problems = append(problems, fmt.Sprintf("%q is set more than once", k))
			continue
		}
		seen[k] = true
		if msg := checkType(item.Val, ft); msg != "" {
			problems = append(problems, fmt.Sprintf("%q: %s", k, msg))
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown configuration key(s) %s", strings.Join(unknown, ", "))
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return seen, hcl.DecodeObject(dst, file)
}

func keyOf(item *ast.ObjectItem) string {
	if len(item.Keys) == 0 {
		return ""
	}
	s, _ := item.Keys[0].Token.Value().(string)
	return s
}

// checkType accepts exactly one literal shape per Go kind.
func checkType(n ast.Node, t reflect.Type) string {
	want := func(tt token.Type, what string) string {
		lit, ok := n.(*ast.LiteralType)
		if !ok || lit.Token.Type != tt {
			return "want " + what
		}
		return ""
	}
	switch t.Kind() {
	case reflect.String:
		lit, ok := n.(*ast.LiteralType)
		if !ok || (lit.Token.Type != token.STRING && lit.Token.Type != token.HEREDOC) {
			return "want a string"
		}
	case reflect.Bool:
		return want(token.BOOL, "true or false")
	case reflect.Int, reflect.Int64, reflect.Int32:
		return want(token.NUMBER, "a whole number")
	case reflect.Slice:
		l, ok := n.(*ast.ListType)
		if !ok {
			return "want a list"
		}
		for _, e := range l.List {
			if msg := checkType(e, t.Elem()); msg != "" {
				return "list element: " + msg
			}
		}
	default:
		return "unsupported field type " + t.String()
	}
	return ""
}
