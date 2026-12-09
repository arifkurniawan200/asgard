package admin

import (
	"bytes"
	"fmt"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

const MaxIconBytes = 512 * 1024 // 512 KB

// ValidateAndDetectIcon validates binary size and inspects actual file magic bytes.
// Only safe raster formats (PNG, JPEG, WebP, ICO) are accepted; SVG and scripts are rejected.
func ValidateAndDetectIcon(raw []byte) (contentType, ext string, err error) {
	if len(raw) == 0 {
		return "", "", fmt.Errorf("%w: icon file is empty", domain.ErrInvalidInput)
	}
	if len(raw) > MaxIconBytes {
		return "", "", fmt.Errorf("%w: icon exceeds maximum size of 512 KB", domain.ErrInvalidInput)
	}

	switch {
	case bytes.HasPrefix(raw, []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}):
		return "image/png", "png", nil
	case len(raw) >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF:
		return "image/jpeg", "jpg", nil
	case len(raw) >= 12 && bytes.Equal(raw[:4], []byte("RIFF")) && bytes.Equal(raw[8:12], []byte("WEBP")):
		return "image/webp", "webp", nil
	case len(raw) >= 4 && raw[0] == 0x00 && raw[1] == 0x00 && raw[2] == 0x01 && raw[3] == 0x00:
		return "image/x-icon", "ico", nil
	default:
		return "", "", fmt.Errorf("%w: unsupported icon format (only PNG, JPEG, WebP, or ICO allowed)", domain.ErrInvalidInput)
	}
}
