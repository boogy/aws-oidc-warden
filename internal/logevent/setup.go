package logevent

import (
	"bytes"
	"context"
	"io"
	"log"
	"log/slog"

	"github.com/boogy/aws-oidc-warden/internal/version"
)

// Setup installs and returns the default JSON logger carrying the base schema attrs.
func Setup(w io.Writer, level slog.Leveler, adapter string) *slog.Logger {
	h := NewHandler(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
	logger := slog.New(h).With(
		slog.String(keyService, serviceName),
		slog.String(keyVersion, version.Version),
		slog.String(keyAdapter, adapter),
		slog.Int(keySchemaVersion, schemaVersion),
	)
	slog.SetDefault(logger)
	// SetDefault bridges the standard log package at INFO, which a higher level would drop.
	log.SetOutput(stdLogWriter{logger: logger, level: level})
	return logger
}

// stdLogWriter logs standard log package output at INFO, or at the configured level when that is higher.
type stdLogWriter struct {
	logger *slog.Logger
	level  slog.Leveler
}

func (w stdLogWriter) Write(p []byte) (int, error) {
	w.logger.Log(context.Background(), max(slog.LevelInfo, w.level.Level()), string(bytes.TrimSuffix(p, []byte("\n"))))
	return len(p), nil
}
