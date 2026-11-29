package blocklist

import (
	"encoding/json"
	"net/http"
)

// APIHandler exposes only a single hostname lookup, never the lists or settings.
// Lookups use the same immutable snapshot and precedence as the DNS resolver.
func APIHandler(store *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		domain, err := ValidateDomain(r.URL.Query().Get("domain"))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			if r.Method != http.MethodHead {
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			}
			return
		}
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(store.Lookup(domain))
		}
	})
}
