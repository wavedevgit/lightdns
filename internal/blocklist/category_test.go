package blocklist

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type categoryTransport func(*http.Request) (*http.Response, error)

func (f categoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func categoryFixture(t *testing.T) *Matcher {
	t.Helper()
	lists := map[string]string{
		StevenBlackURL:      "0.0.0.0 ads.example\n0.0.0.0 overlap.example\n",
		StevenBlackAdultURL: "0.0.0.0 ads.example\n0.0.0.0 adult.example\n0.0.0.0 overlap.example\n",
		HaGeZiTIFURL:        "threat.example\noverlap.example\n",
	}
	loader := &Loader{
		URLs: DefaultURLs(), Block: []string{"custom.example"}, Allow: []string{"safe.threat.example"},
		MaxBytes: 4096,
		Client: &http.Client{Transport: categoryTransport(func(r *http.Request) (*http.Response, error) {
			body, ok := lists[r.URL.String()]
			if !ok {
				return nil, fmt.Errorf("unexpected URL: %s", r.URL)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})},
	}
	matcher, err := loader.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return matcher
}

func TestSourceCategoriesAndDNSParity(t *testing.T) {
	m := categoryFixture(t)
	for _, test := range []struct {
		domain, category, matched string
		blocked                   bool
	}{
		{"ads.example", "mixed", "ads.example", true},
		{"adult.example", "adult", "adult.example", true},
		{"overlap.example", "threat", "overlap.example", true},
		{"sub.threat.example", "threat", "threat.example", true},
		{"SAFE.THREAT.EXAMPLE.", "allowed", "safe.threat.example", false},
		{"notthreat.example", "unlisted", "", false},
		{"threat.example.attacker.test", "unlisted", "", false},
		{"custom.example", "custom", "custom.example", true},
	} {
		t.Run(test.domain, func(t *testing.T) {
			result := m.Lookup(test.domain)
			if result.Category != test.category || result.Blocked != test.blocked || result.MatchedDomain != test.matched {
				t.Fatalf("lookup: %+v", result)
			}
			if result.Blocked != m.Blocked(test.domain) {
				t.Fatal("category lookup disagrees with DNS matching")
			}
		})
	}
}

func TestAdultVariantWithoutBaseIsNotAssumedAdult(t *testing.T) {
	m := New([]string{"example.com"}, nil)
	m.sources = map[string]uint8{"example.com": sourceAdult}
	if result := m.Lookup("example.com"); result.Category != "mixed" {
		t.Fatalf("category without base comparison: %+v", result)
	}
}

func TestCategorySnapshotReplacement(t *testing.T) {
	store := NewStore(categoryFixture(t))
	if !store.Lookup("adult.example").Blocked {
		t.Fatal("expected initial match")
	}
	store.Replace(New(nil, nil))
	if store.Lookup("adult.example").Blocked {
		t.Fatal("stale category after replacement")
	}
}

func TestBlocklistAPI(t *testing.T) {
	handler := APIHandler(NewStore(categoryFixture(t)))
	for _, test := range []struct {
		method, query string
		status        int
	}{
		{"GET", "?domain=adult.example", 200},
		{"HEAD", "?domain=adult.example", 200},
		{"POST", "?domain=adult.example", 405},
		{"GET", "", 400},
		{"GET", "?domain=https://example.com", 400},
		{"GET", "?domain=127.0.0.1", 400},
		{"GET", "?domain=example.com:80", 400},
		{"GET", "?domain=%3Cscript%3E.example", 400},
	} {
		request := httptest.NewRequest(test.method, "/api/blocklist"+test.query, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("%+v: %d %s", test, response.Code, response.Body.String())
		}
		if test.method == "HEAD" && response.Body.Len() != 0 {
			t.Fatal("HEAD returned a body")
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/blocklist?domain=adult.example", nil))
	var result Result
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Category != "adult" || len(result.Sources) != 1 {
		t.Fatalf("unexpected JSON: %s (%v)", response.Body.String(), err)
	}
}
