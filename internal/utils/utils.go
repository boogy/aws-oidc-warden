package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// FormatClaimValue renders a verified claim value as the string used in audit records,
// session tags and condition matching; integral floats render in full decimal.
func FormatClaimValue(raw any) string {
	if s, ok := raw.(string); ok {
		return s
	}
	// IsInf guard: +Inf/-Inf satisfy f == Trunc(f).
	if f, ok := raw.(float64); ok && !math.IsInf(f, 0) && !math.IsNaN(f) &&
		f == math.Trunc(f) {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprintf("%v", raw)
}

// MaxUntrustedValueBytes caps an unverified value quoted into an error or log attribute.
const MaxUntrustedValueBytes = 256

// TruncateUntrusted caps an unverified, caller-controlled value for error and log text; never use it on values that drive decisions.
func TruncateUntrusted(s string) string {
	return Truncate(s, MaxUntrustedValueBytes)
}

// Truncate cuts s to at most limit bytes on a rune boundary, then appends the original length.
func Truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	n := limit
	for i := 0; i < utf8.UTFMax-1 && !utf8.RuneStart(s[n]); i++ {
		n--
	}
	return s[:n] + "...[truncated " + strconv.Itoa(len(s)) + " bytes]"
}

// IsInexactNumber reports whether raw is a float64 of magnitude at least 2^53.
func IsInexactNumber(raw any) bool {
	f, ok := raw.(float64)
	return ok && math.Abs(f) >= 1<<53
}

// ExtractBranchFromRef reduces a branch ref to its short name
// ("refs/heads/main" -> "main"). Anything else is returned unchanged.
func ExtractBranchFromRef(ref string) string {
	if b, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
		return b
	}
	return ref
}

// GetEnv returns the environment variable key, or fallback when it is unset.
// An explicitly empty variable is set, and wins over fallback.
func GetEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

// ParseLogLevel converts a level name to an slog.Level, case-insensitively.
// An unknown name is an error, not a silent fallback to info.
func ParseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.Level(0), fmt.Errorf("invalid log level: %s", level)
	}
}

// RedactToken keeps the first firstN and last lastN bytes of a token and masks
// the rest; a token too short to survive the split is masked entirely.
// Has no callers by design — the pipeline keeps tokens out of logs entirely.
func RedactToken(token string, firstN, lastN int) string {
	if token == "" {
		return ""
	}
	if firstN < 0 {
		firstN = 0
	}
	if lastN < 0 {
		lastN = 0
	}

	tokenLen := len(token)

	// Clamp before summing: firstN+lastN overflows for large counts.
	if firstN > tokenLen {
		firstN = tokenLen
	}
	if lastN > tokenLen {
		lastN = tokenLen
	}

	if tokenLen <= firstN+lastN {
		return strings.Repeat("*", tokenLen)
	}

	return token[:firstN] + "..." + token[tokenLen-lastN:]
}

// SortedKeys returns m's keys in ascending order, nil for an empty map.
func SortedKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

const (
	MinSTSNameLen = 2
	MaxSTSNameLen = 64

	MinSTSSessionSecs     = 900
	MaxSTSSessionSecs     = 43200
	DefaultSTSSessionSecs = 3600
	// RoleChainingMaxSecs is STS's cap on a session assumed from role-session credentials.
	RoleChainingMaxSecs = 3600

	// DefaultMaxConfigBytes is the max_config_bytes default.
	DefaultMaxConfigBytes = 1 << 20
)

// STSNameRule is the pattern a RoleSessionName or SourceIdentity must match.
var STSNameRule = fmt.Sprintf(`[\w+=,.@-]{%d,%d}`, MinSTSNameLen, MaxSTSNameLen)

var (
	invalidSTSNameChars = regexp.MustCompile(`[^\w=,.@-]`)
	stsNamePattern      = regexp.MustCompile(`^` + STSNameRule + `$`)
)

// ValidSTSName reports whether s is a valid STS RoleSessionName or SourceIdentity.
func ValidSTSName(s string) bool { return stsNamePattern.MatchString(s) }

// ValidSTSSessionSecs reports whether secs is within STS's DurationSeconds bounds.
func ValidSTSSessionSecs(secs int32) bool {
	return secs >= MinSTSSessionSecs && secs <= MaxSTSSessionSecs
}

// ReadAllCapped reads r fully, failing rather than truncating when it exceeds limit bytes.
func ReadAllCapped(r io.Reader, limit int64, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", what, limit)
	}
	return data, nil
}

// SanitizeSTSName maps every char outside [\w=,.@-] to '='; '+' is reserved for hash tails.
func SanitizeSTSName(s string) string {
	return invalidSTSNameChars.ReplaceAllLiteralString(s, "=")
}

// FitSanitizedSTSName caps an already-sanitized name at MaxSTSNameLen with a hash tail.
func FitSanitizedSTSName(s string) string {
	if len(s) <= MaxSTSNameLen {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	tail := "+" + hex.EncodeToString(sum[:8])
	return s[:MaxSTSNameLen-len(tail)] + tail
}

// FitSTSName sanitizes then caps at MaxSTSNameLen.
func FitSTSName(s string) string { return FitSanitizedSTSName(SanitizeSTSName(s)) }

// OnLambda reports whether the process runs inside AWS Lambda.
func OnLambda() bool { return os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" }
