package port

import (
	"context"
	"io"
	"time"
)

// ObjectStore manages binary app icon assets and audit export files.
type ObjectStore interface {
	Ping(ctx context.Context) error
	PutObject(ctx context.Context, key, contentType string, body io.Reader, size int64) error
	GetObject(ctx context.Context, key string) (io.ReadCloser, string, error)
	PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error)
	DeleteObject(ctx context.Context, key string) error
}
