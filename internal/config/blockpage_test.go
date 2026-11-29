package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolverOnlyDefaults(t *testing.T) {
	cfg := Default()
	if cfg.BlockPage.Listen != "" || cfg.BlockPage.HTTPSListen != "" || cfg.BlockPage.SelfSigned {
		t.Fatal("block-page listeners must be opt-in")
	}
	if len(cfg.Blocklists.URLs) != 3 {
		t.Fatal("expected three default list sources")
	}
	other := Default()
	cfg.Blocklists.URLs[0] = "changed"
	if other.Blocklists.URLs[0] == "changed" {
		t.Fatal("defaults share mutable source slices")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("blocklists:\n  urls: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSettings(path)
	if err != nil || len(loaded.Blocklists.URLs) != 0 {
		t.Fatalf("explicit empty list did not disable downloads: %v", err)
	}
}

func TestBlockPageValidation(t *testing.T) {
	for _, test := range []struct {
		cfg   BlockPageConfig
		valid bool
	}{
		{BlockPageConfig{}, true},
		{BlockPageConfig{Listen: "127.0.0.1:80"}, true},
		{BlockPageConfig{HTTPSListen: ":443", SelfSigned: true}, true},
		{BlockPageConfig{HTTPSListen: ":443", CertFile: "cert", KeyFile: "key"}, true},
		{BlockPageConfig{HTTPSListen: ":443"}, false},
		{BlockPageConfig{Listen: "bad"}, false},
		{BlockPageConfig{Listen: ":70000"}, false},
		{BlockPageConfig{Listen: ":80", HTTPSListen: ":80", SelfSigned: true}, false},
		{BlockPageConfig{CertFile: "cert"}, false},
		{BlockPageConfig{CertFile: "cert", KeyFile: "key", SelfSigned: true}, false},
	} {
		if err := test.cfg.Validate(); (err == nil) != test.valid {
			t.Fatalf("%+v: %v", test.cfg, err)
		}
	}
}
