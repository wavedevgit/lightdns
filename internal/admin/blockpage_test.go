package admin

import (
	"net/http"
	"testing"

	"lightdns/internal/blocklist"
	"lightdns/internal/config"
)

func TestBlocklistCategoryRequiresSessionOnManagement(t *testing.T) {
	handler, controller, _, _ := newTestAdminServer(t)
	controller.blocks.Replace(blocklist.New([]string{"blocked.example"}, nil))
	response := apiRequest(t, handler, http.MethodGet, "/api/blocklist?domain=blocked.example", "", nil)
	requireStatus(t, response, http.StatusUnauthorized)
	cookie := loginCookie(t, handler, "admin", "correct horse battery staple")
	response = apiRequest(t, handler, http.MethodGet, "/api/blocklist?domain=blocked.example", "", cookie)
	requireStatus(t, response, http.StatusOK)
	result := decodeBody[blocklist.Result](t, response)
	if !result.Blocked || result.Category != "custom" {
		t.Fatalf("unexpected lookup: %+v", result)
	}
}

func TestNoticeSettingsPersistAndRequireRestart(t *testing.T) {
	_, controller, db, _ := newTestAdminServer(t)
	next := controller.Snapshot()
	next.BlockPage = config.BlockPageConfig{Listen: "127.0.0.1:1080", HTTPSListen: "127.0.0.1:1443", SelfSigned: true}
	restart, err := controller.Apply(t.Context(), next)
	if err != nil || !restart {
		t.Fatalf("listener change: restart=%v err=%v", restart, err)
	}
	stored, _, found, err := db.LoadConfig(t.Context())
	if err != nil || !found || stored.BlockPage != next.BlockPage {
		t.Fatalf("notice configuration was not persisted: %+v %v", stored.BlockPage, err)
	}
	next.BlockPage = config.BlockPageConfig{}
	restart, err = controller.Apply(t.Context(), next)
	if err != nil || !restart {
		t.Fatalf("disabling listeners: restart=%v err=%v", restart, err)
	}
}
