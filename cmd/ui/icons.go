package main

import (
	"net/http"

	"KiskaLE/RustDesk-ID/internal/ipc/protocol"
)

// WebView requests one cached PNG at a time instead of sending all images in
// list_apps, whose response must fit in a single pipe message.
func appIconHandler(ipc pipeClient) http.Handler {
	mux := http.NewServeMux()
	// Leave pipe connections available for sync and other dashboard requests.
	slots := make(chan struct{}, 2)
	mux.HandleFunc("GET /app-icons/{fileID}", func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-r.Context().Done():
			return
		}
		var png []byte
		params := protocol.AppIconParams{FileID: r.PathValue("fileID")}
		if err := ipc.Call(r.Context(), "get_app_icon", params, &png); err != nil || len(png) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write(png)
	})
	return mux
}
