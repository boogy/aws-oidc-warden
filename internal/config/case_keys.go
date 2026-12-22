package config

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"strings"

	"github.com/spf13/viper"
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
	if err := d.Decoder.Decode(b, v); err != nil {
		return err
	}
	// The YAML and TOML decoders refuse a repeated key themselves.
	if strings.EqualFold(d.format, "json") {
		if _, err := jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowInvalidUTF8(true)).ReadValue(); err != nil {
			return err
		}
	}
	path, pair := caseVariants(v)
	if pair == nil {
		if key := dottedAndNested(v, "", map[string]bool{}); key != "" {
			return fmt.Errorf("%q is set twice, as a dotted key and a nested one; keep one", key)
		}
		return nil
	}
	return fmt.Errorf("keys %q and %q are the same key, as config keys are case-insensitive; keep one (at %q)",
		pair[0], pair[1], strings.TrimPrefix(path+"."+pair[0], "."))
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
		m := make(map[string]any, len(n))
		for k, v := range n {
			key := fmt.Sprint(k)
			if _, dup := m[key]; dup {
				return "", []string{key, key}
			}
			m[key] = v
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

// dottedAndNested finds a setting written both as "a.b: x" and as "a: {b: x}". Lists are skipped: viper reads no dots there.
func dottedAndNested(m map[string]any, prefix string, seen map[string]bool) string {
	for k, v := range m {
		path := prefix + strings.ToLower(k)
		sub, isMap := v.(map[string]any)
		wasMap, dup := seen[path]
		if dup && (!isMap || !wasMap) {
			return path
		}
		seen[path] = isMap
		if key := dottedAndNested(sub, path+".", seen); key != "" {
			return key
		}
	}
	return ""
}
