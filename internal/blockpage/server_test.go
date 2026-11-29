package blockpage

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lightdns/internal/blocklist"
	"lightdns/internal/config"
)

func TestPublicNoticeIsIsolated(t *testing.T) {
	handler := NewHandler(blocklist.NewStore(blocklist.New([]string{"blocked.example"}, nil)))
	for _, target := range []string{"/", "/arbitrary/path", "/category.js", "/montserrat-black.ttf", "/montserrat-regular.woff2", "/montserrat-medium.woff2", "/montserrat-semibold.woff2", "/api/blocklist?domain=blocked.example"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "https://blocked.example"+target, nil)
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.Len() == 0 {
			t.Fatalf("%s: status=%d", target, response.Code)
		}
		if response.Header().Get("Strict-Transport-Security") != "" {
			t.Fatal("block page must not set HSTS on intercepted domains")
		}
		if response.Header().Get("Content-Security-Policy") == "" {
			t.Fatal("missing CSP")
		}
	}
	for _, target := range []string{"/api/config", "/api/users", "/api/session"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", target, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("management route %s accessible: %d", target, response.Code)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("HEAD", "/", nil))
	if response.Body.Len() != 0 {
		t.Fatal("HEAD returned body")
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("POST", "/", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatal("notice accepted POST")
	}
}

func TestSelfSignedHTTPS(t *testing.T) {
	cfg, err := TLSConfig(config.BlockPageConfig{HTTPSListen: "127.0.0.1:443", SelfSigned: true})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil || cert.IsCA || cert.VerifyHostname("127.0.0.1") != nil {
		t.Fatalf("invalid leaf certificate: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{}); err == nil {
		t.Fatal("self-signed certificate should not be publicly trusted")
	}
	server := httptest.NewUnstartedServer(NewHandler(blocklist.NewStore(blocklist.New(nil, nil))))
	server.TLS = cfg
	server.StartTLS()
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // test only
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || !strings.Contains(string(body), "This domain is blocked.") {
		t.Fatal("HTTPS notice did not render")
	}
}
