// Command validate loads a config with its overlay, mappings file and fragments merged, and exits non-zero if it is invalid.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/handler"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

// overrides maps a configured source URI to a local file read in its place.
type overrides map[string]string

func (o overrides) String() string { return fmt.Sprint(map[string]string(o)) }

func (o overrides) Set(v string) error {
	uri, path, ok := strings.Cut(v, "=")
	if !ok || uri == "" || path == "" {
		return fmt.Errorf("want URI=PATH, got %q", v)
	}
	bucket, key, err := handler.ParseS3URI(uri)
	if err != nil {
		return err
	}
	uri = s3URI(bucket, key)
	if _, dup := o[uri]; dup {
		return fmt.Errorf("%s overridden twice", uri)
	}
	o[uri] = path
	return nil
}

func main() {
	ctx := context.Background()
	logger := logevent.Setup(os.Stderr, slog.LevelInfo, "validate")

	configPath := flag.String("config", "", "Path to the service config file (required)")
	ov := overrides{}
	flag.Var(ov, "override", "s3://URI=PATH: read a local file in place of an S3 source (overlay, mappings_file or config_fragments entry), parsed as the URI's format; write \"=\" in a key as %3D; repeatable")
	offline := flag.Bool("offline", false, "Fail instead of fetching any remote source that has no -override")
	sources := flag.String("sources", "", "Directory holding every S3 source by its key: s3://BUCKET/KEY is read from DIR/KEY, never fetched; -override still wins")
	mappings := flag.String("mappings", "", "Local copy of the service config's mappings_file to validate in its place; an s3:// mappings_file keeps its URI, owner and pin checks")
	strict := flag.Bool("strict", false, "Exit 1 if loading logs any warning, such as an ignored unknown key or a shadowed role grant")
	flag.Parse()
	warnings := countWarnings()

	fail := func(component string, err error) {
		logevent.Error(ctx, logger, logevent.AppInitFailure, "config validation failed",
			slog.String("component", component), slog.String("error", err.Error()))
		os.Exit(1)
	}

	if err := utils.RejectArgs(flag.Args()); err != nil {
		fail("flags", err)
	}
	flag.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			fail("flags", fmt.Errorf("-%s is empty", f.Name))
		}
	})
	if *configPath == "" {
		fail("flags", errors.New("-config is required"))
	}
	if err := config.UseConfigFile(*configPath); err != nil {
		fail("flags", err)
	}

	c := &config.Config{}
	if err := c.LoadConfig(); err != nil {
		fail("config", err)
	}

	var mappingsKey string
	if *mappings != "" {
		var err error
		if mappingsKey, err = useMappings(c, ov, *mappings); err != nil {
			fail("flags", err)
		}
	}

	var consumer aws.AwsConsumerInterface
	if !*offline && *sources == "" {
		consumer = aws.NewAwsConsumer(c)
	}
	cfg, err := run(c, ov, *sources, *offline, consumer, mappingsKey)
	if err != nil {
		fail("config", err)
	}
	if n := warnings.Load(); *strict && n > 0 {
		fail("config", fmt.Errorf("-strict: %d warning(s) logged above", n))
	}
	logevent.Info(ctx, logger, logevent.ConfigValidated, "configuration is valid",
		slog.Int("issuerCount", len(cfg.Issuers)),
		slog.Int("fragmentCount", len(cfg.ConfigFragments)),
		slog.Int("totalMappings", len(cfg.RoleMappings)),
		slog.Int("totalGroups", len(cfg.RoleGroups)))
}

// run runs the service's cold start on the config, reading S3 objects from local files where given.
func run(c *config.Config, ov overrides, dir string, offline bool, consumer aws.AwsConsumerInterface, mappingsKey string) (*config.Config, error) {
	if dir != "" {
		consumer = nil
	} else if offline {
		// An overridden overlay can replace the base sources, so only the merged list counts then.
		if _, ok := ov[overlayURI(c)]; !ok {
			var missing []string
			for _, uri := range remoteSources(c) {
				if _, ok := ov[uri]; !ok {
					missing = append(missing, uri)
				}
			}
			if len(missing) > 0 {
				return nil, offlineError(missing)
			}
		}
		consumer = nil
	}

	local := &localSources{AwsConsumerInterface: consumer, files: ov, dir: dir, limit: c.EffectiveMaxConfigBytes(), used: map[string]bool{}, missing: map[string]bool{}}
	var opts []config.ProviderOption
	for uri, path := range ov {
		if !strings.Contains(uri, "://") {
			opts = append(opts, config.WithLocalRedirect(uri, path))
		}
	}
	cfg, err := handler.CheckConfig(c, local, opts...)
	if err != nil && offline && dir == "" {
		// The failed load stops at one source; a placeholder load reaches them all.
		local.placeholder = true
		logger := slog.Default()
		slog.SetDefault(slog.New(slog.DiscardHandler))
		_, _ = handler.BuildConfigProvider(c, local, opts...)
		slog.SetDefault(logger)
		if len(local.missing) > 0 {
			if strings.Contains(mappingsKey, "://") && !local.used[mappingsKey] && !local.missing[overlayURI(c)] {
				return nil, mappingsMovedError(mappingsKey)
			}
			return nil, offlineError(slices.Sorted(maps.Keys(local.missing)))
		}
	}
	if err != nil {
		return nil, err
	}
	if cfg.MappingsFile != "" && !strings.Contains(cfg.MappingsFile, "://") {
		if _, ok := ov[config.SourceKey(cfg.MappingsFile)]; ok {
			local.used[config.SourceKey(cfg.MappingsFile)] = true
		}
	}

	var unused []string
	for uri := range ov {
		if local.used[uri] {
			continue
		}
		if uri == mappingsKey {
			return nil, mappingsMovedError(uri)
		}
		unused = append(unused, uri)
	}
	if len(unused) > 0 {
		slices.Sort(unused)
		return nil, fmt.Errorf("override matches no configured source: %s", strings.Join(unused, ", "))
	}
	return cfg, nil
}

func mappingsMovedError(uri string) error {
	return fmt.Errorf("-mappings: the S3 overlay moved mappings_file away from %s", uri)
}

func offlineError(missing []string) error {
	return fmt.Errorf("offline: no -override for remote source: %s", strings.Join(missing, ", "))
}

// localSources is the S3 reader the provider fetches through, serving overridden objects from local files.
type localSources struct {
	aws.AwsConsumerInterface // nil when offline
	files                    overrides
	dir                      string // read s3://BUCKET/KEY from dir/KEY when set
	limit                    int
	mu                       sync.Mutex
	used                     map[string]bool // guarded by mu while the provider fetches
	missing                  map[string]bool // offline reads without an override; guarded by mu
	placeholder              bool            // serve "{}" for a missing or unreadable source, to collect them all
}

func (l *localSources) read(bucket, key string) (data []byte, ok bool, err error) {
	uri := s3URI(bucket, key)
	path, ok := l.files[uri]
	if !ok && l.dir != "" {
		if !filepath.IsLocal(key) {
			return nil, false, fmt.Errorf("source %s: key does not name a file under -sources", uri)
		}
		data, err := readCapped(filepath.Join(l.dir, filepath.FromSlash(key)), l.limit)
		if err != nil {
			return nil, false, fmt.Errorf("source %s: %w", uri, err)
		}
		return data, true, nil
	}
	if !ok {
		if l.AwsConsumerInterface == nil {
			l.mu.Lock()
			l.missing[uri] = true
			l.mu.Unlock()
			if l.placeholder {
				return []byte("{}"), true, nil
			}
			return nil, false, offlineError([]string{uri})
		}
		return nil, false, nil
	}
	l.mu.Lock()
	l.used[uri] = true
	l.mu.Unlock()
	data, err = readCapped(path, l.limit)
	if err != nil {
		if l.placeholder {
			return []byte("{}"), true, nil
		}
		return nil, true, fmt.Errorf("override %s: %w", uri, err)
	}
	return data, true, nil
}

func (l *localSources) GetS3ObjectIfChanged(ctx context.Context, bucket, key, prevETag, owner string) ([]byte, string, error) {
	data, ok, err := l.read(bucket, key)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return l.AwsConsumerInterface.GetS3ObjectIfChanged(ctx, bucket, key, prevETag, owner)
	}
	return data, config.ContentDigest(data), nil
}

func (l *localSources) GetS3Object(ctx context.Context, bucket, key string) (io.ReadCloser, error) {
	data, ok, err := l.read(bucket, key)
	if err != nil {
		return nil, err
	}
	if !ok {
		return l.AwsConsumerInterface.GetS3Object(ctx, bucket, key)
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// useMappings substitutes path for c's mappings_file and returns the override key it added.
func useMappings(c *config.Config, ov overrides, path string) (string, error) {
	uri := c.MappingsFile
	if uri == "" {
		return "", errors.New("-mappings: the base config sets no mappings_file (one set by the S3 overlay cannot be replaced)")
	}
	if !strings.Contains(uri, "://") {
		for _, f := range c.ConfigFragments {
			if config.SameSource(f, path) {
				return "", fmt.Errorf("-mappings: %s is also listed in config_fragments as %s", path, f)
			}
			if config.SameSource(f, uri) {
				return "", fmt.Errorf("-mappings: mappings_file %s is also listed in config_fragments as %s", uri, f)
			}
		}
		ov[config.SourceKey(uri)] = path
		return config.SourceKey(uri), nil
	}
	bucket, key, err := handler.ParseS3URI(uri)
	if err != nil {
		return "", fmt.Errorf("-mappings: mappings_file: %w", err)
	}
	uri = s3URI(bucket, key)
	if _, dup := ov[uri]; dup {
		return "", fmt.Errorf("-mappings: %s is also given with -override", uri)
	}
	ov[uri] = path
	return uri, nil
}

func overlayURI(c *config.Config) string {
	if !c.HasS3Overlay() {
		return ""
	}
	return s3URI(c.S3ConfigBucket, c.S3ConfigPath)
}

// s3URI is the one form overrides, the offline check and the S3 reader match on; it round-trips through ParseS3URI.
func s3URI(bucket, key string) string {
	// "=" is escaped so a reported URI pasted into -override URI=PATH splits at the right "=".
	return strings.ReplaceAll((&url.URL{Scheme: "s3", Host: bucket, Path: "/" + key}).String(), "=", "%3D")
}

// remoteSources lists the sources the provider would still fetch over the network.
func remoteSources(c *config.Config) []string {
	var out []string
	if uri := overlayURI(c); uri != "" {
		out = append(out, uri)
	}
	for _, uri := range append([]string{c.MappingsFile}, c.ConfigFragments...) {
		if !strings.Contains(uri, "://") {
			continue
		}
		// An unparseable URI is left to the fetcher, which reports why.
		if bucket, key, err := handler.ParseS3URI(uri); err == nil {
			out = append(out, s3URI(bucket, key))
		}
	}
	return out
}

// readCapped reads path under the same max_config_bytes cap the service applies to the S3 overlay.
func readCapped(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return utils.ReadAllCapped(f, int64(limit), path)
}

// warnCounter counts records at Warn or above, except the notice every apigw/alb config logs and the AWS SDK's own messages.
type warnCounter struct {
	slog.Handler
	n *atomic.Int64
}

func (w warnCounter) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn && !isEvent(r, logevent.ConfigJWTValidationDelegated) && !isEvent(r, logevent.AWSSDKMessage) {
		w.n.Add(1)
	}
	return w.Handler.Handle(ctx, r)
}

func (w warnCounter) WithAttrs(attrs []slog.Attr) slog.Handler {
	return warnCounter{w.Handler.WithAttrs(attrs), w.n}
}

func (w warnCounter) WithGroup(name string) slog.Handler {
	return warnCounter{w.Handler.WithGroup(name), w.n}
}

func isEvent(r slog.Record, e logevent.Event) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		found = a.Key == "eventType" && a.Value.String() == e.String()
		return !found
	})
	return found
}

// countWarnings wraps the default logger so every later warning is counted.
func countWarnings() *atomic.Int64 {
	n := &atomic.Int64{}
	slog.SetDefault(slog.New(warnCounter{slog.Default().Handler(), n}))
	return n
}
