package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// Patterns is a list of regex patterns OR'd together; decodes from a scalar or a list. Nil means the key was absent.
type Patterns []string

// patternsType is the decode target the mapstructure hook below keys on.
var patternsType = reflect.TypeFor[Patterns]()

// Decode targets nilConditionHookFunc keys on.
var (
	conditionPtrType = reflect.TypeFor[*Condition]()
	conditionsType   = reflect.TypeFor[[]*Condition]()
	claimMapType     = reflect.TypeFor[map[string]Patterns]()
)

// UnmarshalJSON mirrors the mapstructure hook's string-or-list decode: cloneConfig round-trips through encoding/json.
func (p *Patterns) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*p = list
		return nil
	}
	var one string
	if err := json.Unmarshal(data, &one); err != nil {
		return fmt.Errorf("pattern must be a string or a list of strings: %w", err)
	}
	*p = Patterns{one}
	return nil
}

// stringToPatternsHookFunc decodes a scalar into Patterns; must precede StringToSliceHookFunc(",") so regex commas survive.
func stringToPatternsHookFunc() mapstructure.DecodeHookFuncType {
	return func(from, to reflect.Type, data any) (any, error) {
		if to != patternsType {
			return data, nil
		}
		// Empty key (`ref:`, `subject:`): empty Patterns, rejected later as gating nothing; needs DecodeNil.
		if v := reflect.ValueOf(data); !v.IsValid() || ((v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.IsNil()) {
			return Patterns{}, nil
		}
		// Weak decoding would turn a bool into "0" or "1", which never matches the claim text "false" or "true".
		if b, ok := data.(bool); ok {
			return Patterns{strconv.FormatBool(b)}, nil
		}
		if l, ok := data.([]any); ok {
			out := slices.Clone(l)
			for i, e := range out {
				if b, ok := e.(bool); ok {
					out[i] = strconv.FormatBool(b)
				}
			}
			return out, nil
		}
		if from.Kind() != reflect.String {
			return data, nil
		}
		return Patterns{reflect.ValueOf(data).String()}, nil
	}
}

// nilConditionHookFunc keeps a valueless `conditions:`, group or `claims:` key from passing as an absent one.
func nilConditionHookFunc() mapstructure.DecodeHookFuncType {
	return func(_, to reflect.Type, data any) (any, error) {
		if to != conditionPtrType && to != conditionsType && to != claimMapType {
			return data, nil
		}
		v := reflect.ValueOf(data)
		valueless := !v.IsValid() || ((v.Kind() == reflect.Slice || v.Kind() == reflect.Map || v.Kind() == reflect.Pointer) && v.IsNil())
		if !valueless {
			return data, nil
		}
		switch to {
		case conditionPtrType:
			return &Condition{}, nil
		case conditionsType:
			return []*Condition{}, nil
		}
		return nil, errors.New("claims has no value; list at least one claim or remove the key")
	}
}

// emptyBoolHookFunc rejects "" for a boolean, which weak decoding reads as false.
func emptyBoolHookFunc() mapstructure.DecodeHookFuncType {
	return func(_, to reflect.Type, data any) (any, error) {
		if to.Kind() == reflect.Bool && data == "" {
			return nil, errors.New(`must be true or false, not ""; remove the key for its default`)
		}
		return data, nil
	}
}

// restrictionLists are the lists that restrict nothing when empty, by the block holding them.
var restrictionLists = map[reflect.Type][]string{
	reflect.TypeFor[CrossAccount](): {"cross_account.allowed_accounts", "cross_account.denied_accounts"},
	reflect.TypeFor[IssuerConfig](): {"required_claims"},
	reflect.TypeFor[IdPConfig]():    {"idp.kms_allowed_regions"},
}

// emptyRestrictionHookFunc warns about "" for a restriction list that no environment variable sets.
func emptyRestrictionHookFunc() mapstructure.DecodeHookFuncType {
	return func(_, to reflect.Type, data any) (any, error) {
		m, ok := data.(map[string]any)
		if !ok {
			return data, nil
		}
		for _, key := range restrictionLists[to] {
			if m[key[strings.LastIndex(key, ".")+1:]] != "" || setByEnv(key) {
				continue
			}
			attrs := []slog.Attr{slog.String("warning", "restriction_list_empty_string"), slog.String("key", key)}
			if issuer, ok := m["issuer"].(string); ok && to == reflect.TypeFor[IssuerConfig]() {
				attrs = append(attrs, slog.String("issuer", issuer))
			}
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				`"" is read as an empty list, which restricts nothing; list the values, or write [] if that is intended`, attrs...)
		}
		return data, nil
	}
}

var entryPolicyTypes = []reflect.Type{reflect.TypeFor[RoleMapping](), reflect.TypeFor[RoleGroupDefaults]()}

// emptyEntryPolicyHookFunc rejects an empty or whitespace-only session_policy or session_policy_file on a mapping or group defaults.
func emptyEntryPolicyHookFunc() mapstructure.DecodeHookFuncType {
	return func(_, to reflect.Type, data any) (any, error) {
		m, ok := data.(map[string]any)
		if !ok || !slices.Contains(entryPolicyTypes, to) {
			return data, nil
		}
		for _, key := range []string{"session_policy", "session_policy_file"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("%s must not be empty", key)
			}
		}
		return data, nil
	}
}

// commaListHookFunc splits a string into a list with entries trimmed; a blank entry stays so validation sees it.
func commaListHookFunc() mapstructure.DecodeHookFuncType {
	return func(_, to reflect.Type, data any) (any, error) {
		s, ok := data.(string)
		if !ok || s == "" || to != reflect.TypeFor[[]string]() {
			return data, nil
		}
		list := strings.Split(s, ",")
		for i, e := range list {
			if e = strings.TrimSpace(e); e != "" {
				list[i] = e
			}
		}
		return list, nil
	}
}

// decoderOptions returns the mapstructure options every config unmarshal must pass, re-composing viper's default hooks; md may be nil.
func decoderOptions(md *mapstructure.Metadata) []viper.DecoderConfigOption {
	return []viper.DecoderConfigOption{
		viper.DecodeHook(mapstructure.ComposeDecodeHookFunc(
			roleEntryHookFunc(),
			emptyEntryPolicyHookFunc(),
			emptyBoolHookFunc(),
			emptyRestrictionHookFunc(),
			stringToPatternsHookFunc(),
			nilConditionHookFunc(),
			mapstructure.StringToTimeDurationHookFunc(),
			commaListHookFunc(),
			mapstructure.StringToSliceHookFunc(","),
		)),
		// DecodeNil: affects only the keys the hooks above claim.
		func(c *mapstructure.DecoderConfig) { c.DecodeNil = true; c.Metadata = md },
	}
}

// fileOnly re-reads v's config file without env overrides.
func fileOnly(v *viper.Viper) (*viper.Viper, error) {
	f := viper.New()
	f.SetConfigFile(v.ConfigFileUsed())
	if err := f.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("problem re-reading config file: %w", err)
	}
	return f, nil
}

const (
	removedTransitiveKey = "tag_auth.transitive_session_tags"
	removedTransitiveEnv = "AOW_TAG_AUTH_TRANSITIVE_SESSION_TAGS"
)

// rejectUnusedKeys fails on an unclaimed nested key; top-level ones only warn. v must not apply env overrides.
func rejectUnusedKeys(v *viper.Viper, unused []string, source string) error {
	unused = slices.Sorted(slices.Values(unused))
	for _, key := range unused {
		if key == removedTransitiveKey {
			if b, err := strconv.ParseBool(fmt.Sprint(v.Get(key))); err == nil && !b {
				continue
			}
			return fmt.Errorf("%s: %s was removed: use session_tags_transitive", source, key)
		}
		if strings.ContainsAny(key, ".[") {
			return fmt.Errorf("%s: unknown key %q is not a config field (check the spelling)", source, key)
		}
	}
	for _, key := range unused {
		if key == removedTransitiveKey {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "removed config key is ignored: use session_tags_transitive",
				slog.String("warning", "removed_config_key"),
				slog.String("key", key),
				slog.String("source", source))
			continue
		}
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "unknown top-level config key is ignored",
			slog.String("warning", "unknown_config_key"),
			slog.String("key", key),
			slog.String("source", source))
	}
	return nil
}
