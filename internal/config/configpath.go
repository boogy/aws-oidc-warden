package config

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/spf13/viper"
)

var configExts = []string{"yaml", "yml", "json", "toml"}

// UseConfigFile points LoadConfig at the exact config file p, or at <CONFIG_NAME>.<ext> inside directory p. An empty p is a no-op.
func UseConfigFile(p string) error {
	if p == "" {
		return nil
	}
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		name := utils.GetEnv("CONFIG_NAME", "config")
		var skipErr error
		f, err := findConfigFile([]string{p}, name, func(_ string, err error) { skipErr = err })
		if err = cmp.Or(err, skipErr); err != nil {
			return err
		}
		if f == "" {
			return fmt.Errorf("no %s.{%s} config file in directory %s", name, strings.Join(configExts, ","), p)
		}
		return os.Setenv("CONFIG_FILE", f)
	}
	return os.Setenv("CONFIG_FILE", p)
}

// systemConfigDir is searched before CONFIG_PATH.
var systemConfigDir = "/etc/aws-oidc-warden/"

// findConfigFile returns <name>.<ext> from the first dir holding one, or "" if none does; a second supported candidate, or only an unsupported one, is an error. onSkip gets each dir that cannot be searched.
func findConfigFile(dirs []string, name string, onSkip func(dir string, err error)) (string, error) {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		dir = expandDir(dir)
		var found, unsupported []string
		var statErr error
		for _, ext := range viper.SupportedExts {
			f := filepath.Join(dir, name+"."+ext)
			st, err := os.Stat(f)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					statErr = cmp.Or(statErr, err)
				}
				continue
			}
			if st.IsDir() {
				continue
			}
			if slices.Contains(configExts, ext) {
				found = append(found, f)
			} else {
				unsupported = append(unsupported, f)
			}
		}
		switch {
		case len(found) > 1:
			return "", fmt.Errorf("ambiguous config in directory %s: %s", dir, strings.Join(found, ", "))
		case len(found) == 1:
			return found[0], nil
		case len(unsupported) > 0:
			return "", unsupportedExt(unsupported[0])
		case statErr != nil:
			onSkip(dir, statErr)
		}
	}
	return "", nil
}

func warnConfigDirSkipped(dir string, err error) {
	logevent.Warn(context.Background(), nil, logevent.ConfigWarning, "config directory cannot be searched and is skipped",
		slog.String("warning", "config_dir_unreadable"), slog.String("dir", dir), slog.String("error", err.Error()))
}

// unsupportedExt is nil when f has a yaml/yml/json/toml extension.
func unsupportedExt(f string) error {
	if ext := strings.TrimPrefix(filepath.Ext(f), "."); !slices.Contains(configExts, ext) {
		return fmt.Errorf("config file %s: unsupported extension %q (want %s)", f, ext, strings.Join(configExts, ", "))
	}
	return nil
}

// expandDir expands $HOME and env vars the way viper.AddConfigPath does.
func expandDir(dir string) string {
	if dir == "$HOME" || strings.HasPrefix(dir, "$HOME"+string(os.PathSeparator)) {
		if home, err := os.UserHomeDir(); err == nil {
			dir = home + dir[len("$HOME"):]
		}
	}
	return os.ExpandEnv(dir)
}
