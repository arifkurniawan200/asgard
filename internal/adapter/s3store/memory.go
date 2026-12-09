package s3store

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"sync"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

var _ port.ObjectStore = (*MemoryStore)(nil)

type memObject struct {
	contentType string
	data        []byte
}

// MemoryStore is an in-memory ObjectStore adapter for tests and local offline runs.
type MemoryStore struct {
	mu      sync.RWMutex
	objects map[string]memObject
}

func NewMemory() *MemoryStore {
	return &MemoryStore{
		objects: make(map[string]memObject),
	}
}

func (m *MemoryStore) Ping(context.Context) error {
	return nil
}

func (m *MemoryStore) PutObject(_ context.Context, key, contentType string, body io.Reader, _ int64) error {
	raw, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = memObject{
		contentType: contentType,
		data:        raw,
	}
	return nil
}

func (m *MemoryStore) GetObject(_ context.Context, key string) (io.ReadCloser, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	obj, ok := m.objects[key]
	if !ok {
		return nil, "", domain.ErrNotFound
	}
	cp := append([]byte(nil), obj.data...)
	return io.NopCloser(bytes.NewReader(cp)), obj.contentType, nil
}

func (m *MemoryStore) PresignGet(_ context.Context, key string, expiry time.Duration) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.objects[key]; !ok {
		return "", domain.ErrNotFound
	}
	return fmt.Sprintf("memory://object/%s?expires_in=%d", url.PathEscape(key), int(expiry.Seconds())), nil
}

func (m *MemoryStore) DeleteObject(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, key)
	return nil
}
