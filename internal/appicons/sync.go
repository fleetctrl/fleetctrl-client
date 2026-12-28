// Package appicons caches Hub thumbnails independently of installation status.
package appicons

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"KiskaLE/RustDesk-ID/internal/database"
)

const maxSize = 256 << 10

var syncing sync.Mutex

// Sync runs in the background. Failed downloads stay pending for a later sync.
func Sync(ctx context.Context, repo *database.SQLiteRepository, serverURL string) {
	if !syncing.TryLock() {
		return
	}
	defer syncing.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	icons, err := repo.MissingIcons(ctx)
	if err != nil {
		return
	}
	for _, icon := range icons {
		if ctx.Err() != nil {
			return
		}
		data, err := download(ctx, serverURL, icon)
		if err == nil {
			_ = repo.StoreAppIcon(ctx, icon.FileID, data)
		}
	}
}

func download(ctx context.Context, serverURL string, icon database.PendingIcon) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	path := serverURL + "/apps/icon/" + url.PathEscape(icon.ReleaseID) + "/" + url.PathEscape(icon.FileID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch icon: %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("icon exceeds %d bytes", maxSize)
	}
	// Bound decoded dimensions before validating the full PNG.
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if config.Width > 512 || config.Height > 512 {
		return nil, fmt.Errorf("invalid icon dimensions")
	}
	if _, err := png.Decode(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return data, nil
}
