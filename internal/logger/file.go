package logger

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// maxLogFileBytes is the size above which ConfigureFileLogger starts the log file again.
const maxLogFileBytes = 10 << 20

// ConfigureFileLogger creates a logger at the given level that writes to the file at path, stores it in the
// returned context, and returns the context. The interactive chat uses it, because log lines on stderr would break
// the screen. The file has mode 0600 and starts empty when it is larger than 10 MB.
func ConfigureFileLogger(ctx context.Context, logLevel, path string) (context.Context, error) {
	level, err := zapcore.ParseLevel(logLevel)
	if err != nil {
		return ctx, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return ctx, fmt.Errorf("create log folder: %w", err)
	}
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogFileBytes {
		flags |= os.O_TRUNC
	}
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return ctx, fmt.Errorf("open log file: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return ctx, fmt.Errorf("protect log file: %w", err)
	}

	encoder := zapcore.NewConsoleEncoder(zap.NewDevelopmentEncoderConfig())
	core := zapcore.NewCore(encoder, zapcore.Lock(file), zap.NewAtomicLevelAt(level))
	return context.WithValue(ctx, ctxKey{}, &Logger{zap.New(core)}), nil
}
