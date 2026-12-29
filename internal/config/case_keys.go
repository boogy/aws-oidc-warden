package config

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// rejectCaseVariants makes viper fail on keys it would silently merge: equal but for case, repeated in JSON, or both dotted and nested.
var rejectCaseVariants = viper.WithDecoderRegistry(caseRegistry{viper.NewCodecRegistry()})

type caseRegistry struct{ viper.DecoderRegistry }

func (r caseRegistry) Decoder(format string) (viper.Decoder, error) {
	d, err := r.DecoderRegistry.Decoder(format)
	if err != nil {
		return nil, err
	}
	return caseDecoder{d, format}, nil
}

type caseDecoder struct {
	viper.Decoder
	format string
}

func (d caseDecoder) Decode(b []byte, v map[string]any) error {
	format := strings.ToLower(d.format)
	decode := d.Decoder.Decode
	if format == "yaml" || format == "yml" {
		decode = decodeOneYAML
	}
	if err := decode(b, v); err != nil {
		return err
	}
	// The YAML and TOML decoders refuse a repeated key themselves.
	if format == "json" {
		if _, err := jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowInvalidUTF8(true)).ReadValue(); err != nil {
			return err
		}
	}
	path, pair := caseVariants(v)
	if pair == nil {
		if key := dottedAndNested(v); key != "" {
			return fmt.Errorf("%q is set twice, as a dotted key and under its parent; keep one", key)
		}
		return checkDottedNames(v)
	}
	return fmt.Errorf("keys %q and %q are the same key, as config keys are case-insensitive; keep one (at %q)",
		pair[0], pair[1], strings.TrimPrefix(path+"."+pair[0], "."))
}

// decodeOneYAML is viper's YAML decoding, failing on content after the first document, which viper drops.
func decodeOneYAML(b []byte, v map[string]any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := doc.Decode(&v); err != nil {
		return err
	}
	for {
		var extra any
		if err := dec.Decode(&extra); errors.Is(err, io.EOF) {
			warnRewrittenValues(&doc, "", false, map[patternVisit]bool{})
			return nil
		} else if err != nil {
			return fmt.Errorf("content after the first YAML document: %w", err)
		}
		if extra != nil {
			return errors.New("only one YAML document is read; remove the \"---\" or \"...\" line and merge what follows it")
		}
	}
}

// patternVisit is one node seen inside or outside a pattern; an anchor can be both.
type patternVisit struct {
	node      *yaml.Node
	inPattern bool
}

// warnRewrittenValues warns about each unquoted number or boolean under a subject or condition whose decoded text differs from the file's.
func warnRewrittenValues(n *yaml.Node, key string, inPattern bool, seen map[patternVisit]bool) {
	if seen[patternVisit{n, inPattern}] {
		return
	}
	seen[patternVisit{n, inPattern}] = true
	switch n.Kind {
	case yaml.AliasNode:
		warnRewrittenValues(n.Alias, key, inPattern, seen)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			lower := strings.ToLower(k)
			warnRewrittenValues(n.Content[i+1], k, inPattern || lower == "conditions" || lower == "subject" || lower == "subjects", seen)
		}
	case yaml.ScalarNode:
		if tag := n.ShortTag(); !inPattern || (tag != "!!int" && tag != "!!float" && tag != "!!bool") {
			return
		}
		var v any
		if n.Decode(&v) != nil {
			return
		}
		read := fmt.Sprint(v)
		if f, ok := v.(float64); ok {
			read = strconv.FormatFloat(f, 'f', -1, 64)
		}
		if read != n.Value {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "an unquoted value in a pattern is read as a different text; write the claim's exact text, in quotes",
				slog.String("warning", "pattern_value_rewritten"),
				slog.String("key", key),
				slog.Int("line", n.Line),
				slog.String("written", n.Value),
				slog.String("pattern", read))
		}
	default:
		for _, c := range n.Content {
			warnRewrittenValues(c, key, inPattern, seen)
		}
	}
}

// checkDottedNames refuses a role set name viper would split at its dot, and a dotted role key whose empty value viper drops.
func checkDottedNames(v map[string]any) error {
	for k, val := range v {
		lower := strings.ToLower(k)
		if sets, ok := val.(map[string]any); ok && lower == "role_sets" {
			for name := range sets {
				if strings.Contains(name, ".") {
					return fmt.Errorf("role_sets name %q must not contain a dot", name)
				}
			}
		}
		if section, _, ok := strings.Cut(lower, "."); ok && (section == "role_mappings" || section == "role_groups") && hasEmptyValue(val) {
			return fmt.Errorf("%q holds an empty value that would be ignored; write it under %q", k, section)
		}
	}
	return nil
}

// hasEmptyValue reports a null or empty map in v, outside lists.
func hasEmptyValue(v any) bool {
	if n, ok := v.(map[any]any); ok {
		v, _ = stringKeys(n)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return v == nil
	}
	for _, e := range m {
		if hasEmptyValue(e) {
			return true
		}
	}
	return len(m) == 0
}

// caseVariants finds two keys of one map, at any depth, that are equal when lower-cased, and the path of that map.
func caseVariants(node any) (path string, pair []string) {
	switch n := node.(type) {
	case []any:
		for i, v := range n {
			if sub, pair := caseVariants(v); pair != nil {
				return fmt.Sprintf("[%d]%s", i, sub), pair
			}
		}
	case map[any]any:
		m, repeated := stringKeys(n)
		if repeated != "" {
			return "", []string{repeated, repeated}
		}
		return caseVariants(m)
	case map[string]any:
		var mixed map[string]string
		for k, v := range n {
			if lower := strings.ToLower(k); lower != k {
				if _, dup := n[lower]; dup {
					return "", []string{lower, k}
				}
				if other, dup := mixed[lower]; dup {
					return "", []string{min(other, k), max(other, k)}
				}
				if mixed == nil {
					mixed = map[string]string{}
				}
				mixed[lower] = k
			}
			if sub, pair := caseVariants(v); pair != nil {
				return "." + k + sub, pair
			}
		}
	}
	return "", nil
}

// stringKeys converts a YAML map that has a non-string key, and returns a key that two entries convert to.
func stringKeys(n map[any]any) (m map[string]any, repeated string) {
	m = make(map[string]any, len(n))
	for k, v := range n {
		key := fmt.Sprint(k)
		if _, dup := m[key]; dup {
			return nil, key
		}
		m[key] = v
	}
	return m, ""
}

// dottedAndNested finds a setting written both as "a.b: x" and under "a:". Lists are skipped: viper reads no dots there.
func dottedAndNested(m map[string]any) string {
	seen := map[string]bool{}
	if key := collectSettings(m, "", seen); key != "" {
		return key
	}
	for path := range seen {
		for i, c := range path {
			if isMap, ok := seen[path[:i]]; c == '.' && ok && !isMap {
				return path[:i]
			}
		}
	}
	return ""
}

// collectSettings records each path in seen, true for a map, and returns a path that holds two values.
func collectSettings(m map[string]any, prefix string, seen map[string]bool) string {
	for k, v := range m {
		path := prefix + strings.ToLower(k)
		if n, ok := v.(map[any]any); ok {
			v, _ = stringKeys(n)
		}
		// allSettings takes a map-form role list whole, so a dotted key beside it is lost.
		if path == "role_mappings" || path == "role_groups" {
			v = nil
		}
		sub, isMap := v.(map[string]any)
		wasMap, dup := seen[path]
		if dup && (!isMap || !wasMap) {
			return path
		}
		seen[path] = isMap
		if key := collectSettings(sub, path+".", seen); key != "" {
			return key
		}
	}
	return ""
}
