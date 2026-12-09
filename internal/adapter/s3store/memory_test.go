package s3store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

func TestMemoryObjectStore(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	payload := []byte("hello-icon-bytes")
	if err := store.PutObject(ctx, "icons/app-1/logo.png", "image/png", bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	rc, ct, err := store.GetObject(ctx, "icons/app-1/logo.png")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if ct != "image/png" || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected object ct=%q data=%q", ct, got)
	}

	u, err := store.PresignGet(ctx, "icons/app-1/logo.png", 5*time.Minute)
	if err != nil || !strings.Contains(u, "expires_in=300") {
		t.Fatalf("unexpected presign url=%q err=%v", u, err)
	}

	if err := store.DeleteObject(ctx, "icons/app-1/logo.png"); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}
	if _, _, err := store.GetObject(ctx, "icons/app-1/logo.png"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
