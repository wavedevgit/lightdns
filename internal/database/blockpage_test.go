package database

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"lightdns/internal/config"
)

func TestLegacyConfigurationKeepsNoticeDisabledAndSourcesUnchanged(t *testing.T) {
	store, err := Open(t.Context(), filepath.Join(t.TempDir(), "lightdns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := config.Default()
	cfg.Blocklists.URLs = []string{"https://example.com/my-list"}
	raw, err := encodeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Emulate the version-1 JSON written before block_page existed.
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	delete(envelope["config"].(map[string]any), "block_page")
	raw, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(t.Context(), configurationKey, string(raw)); err != nil {
		t.Fatal(err)
	}
	loaded, _, found, err := store.LoadConfig(t.Context())
	if err != nil || !found {
		t.Fatalf("old configuration did not load: %v", err)
	}
	if loaded.BlockPage != (config.BlockPageConfig{}) {
		t.Fatal("upgrade enabled notice listeners")
	}
	if len(loaded.Blocklists.URLs) != 1 || loaded.Blocklists.URLs[0] != cfg.Blocklists.URLs[0] {
		t.Fatal("upgrade replaced saved source preferences")
	}
}
