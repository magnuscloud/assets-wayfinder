package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magnuscloud/assets-wayfinder/internal/check"
	"github.com/magnuscloud/assets-wayfinder/internal/config"
	"github.com/magnuscloud/assets-wayfinder/internal/provider"
)

const tok = "test-token-0123456789"

func newServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return &Server{
		Port:  9000,
		Token: tok,
		Load:  func() (*config.Set, error) { return config.LoadDir(dir) },
		Doctor: func(_ context.Context, tg provider.Target) *check.Report {
			r := &check.Report{Client: tg.Client.Client, Account: tg.Account.Name}
			name := "account"
			if tg.Resource != nil {
				name = tg.Resource.Name
			}
			r.Add(check.Result{Section: "Test", Name: name, Status: check.Pass})
			return r
		},
		Favorites: &Favorites{Path: filepath.Join(t.TempDir(), "favorites.json")},
		Version:   "test",
	}
}

type reqOpt func(*http.Request)

func withCookie(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookieName, Value: tok}) }
func withOrigin(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:9000") }
func jsonBody(r *http.Request)   { r.Header.Set("Content-Type", "application/json") }
func host(h string) reqOpt       { return func(r *http.Request) { r.Host = h } }
func origin(o string) reqOpt     { return func(r *http.Request) { r.Header.Set("Origin", o) } }

func do(t *testing.T, s *Server, method, target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "127.0.0.1:9000"
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestTokenBecomesCookie(t *testing.T) {
	s := newServer(t)
	w := do(t, s, "GET", "/?token="+tok, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("got %d %v", w.Code, w.Header())
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Value != tok || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", c)
	}
	if w := do(t, s, "GET", "/?token=wrong", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
}

func TestRequestsNeedCookieAndLocalHost(t *testing.T) {
	s := newServer(t)
	if w := do(t, s, "GET", "/api/clients", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no cookie: %d", w.Code)
	}
	if w := do(t, s, "GET", "/api/clients", "", withCookie, host("evil.example:9000")); w.Code != http.StatusForbidden {
		t.Fatalf("rebinding host: %d", w.Code)
	}
	if w := do(t, s, "GET", "/api/clients", "", withCookie, host("localhost:9000")); w.Code != http.StatusOK {
		t.Fatalf("localhost: %d", w.Code)
	}
	if w := do(t, s, "GET", "/", "", withCookie); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Wayfinder") {
		t.Fatalf("index: %d", w.Code)
	}
	if csp := do(t, s, "GET", "/", "", withCookie).Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("csp: %q", csp)
	}
}

func TestWritesNeedOrigin(t *testing.T) {
	s := newServer(t)
	body := `["acme-prod/web-01"]`
	if w := do(t, s, "PUT", "/api/favorites", body, withCookie, jsonBody); w.Code != http.StatusForbidden {
		t.Fatalf("no origin: %d", w.Code)
	}
	if w := do(t, s, "PUT", "/api/favorites", body, withCookie, jsonBody, origin("https://evil.example")); w.Code != http.StatusForbidden {
		t.Fatalf("other origin: %d", w.Code)
	}
	if w := do(t, s, "PUT", "/api/favorites", body, withCookie, withOrigin); w.Code != http.StatusBadRequest {
		t.Fatalf("missing content type: %d", w.Code)
	}
}

func TestClientsAndFavorites(t *testing.T) {
	s := newServer(t)
	w := do(t, s, "GET", "/api/clients", "", withCookie)
	var resp clientsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Clients) != 1 || resp.Clients[0].Client != "acme" || len(resp.Clients[0].Resources) != 5 {
		t.Fatalf("clients: %s", w.Body)
	}
	if !strings.Contains(w.Body.String(), `"instance_id":"i-0abc1234def567890"`) {
		t.Fatalf("json should use snake_case keys: %s", w.Body)
	}

	w = do(t, s, "PUT", "/api/favorites", `["acme-prod/web-01","acme-prod/web-01","acme-dev/eks-dev"]`, withCookie, withOrigin, jsonBody)
	if w.Code != http.StatusOK {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	w = do(t, s, "GET", "/api/favorites", "", withCookie)
	if strings.TrimSpace(w.Body.String()) != `["acme-prod/web-01","acme-dev/eks-dev"]` {
		t.Fatalf("favorites: %s", w.Body)
	}
	if w := do(t, s, "PUT", "/api/favorites", `["../etc/passwd"]`, withCookie, withOrigin, jsonBody); w.Code != http.StatusBadRequest {
		t.Fatalf("bad key accepted: %d", w.Code)
	}
}

func TestDoctorEndpoint(t *testing.T) {
	s := newServer(t)
	w := do(t, s, "POST", "/api/doctor", `{"account":"acme-prod","resource":"web-01"}`, withCookie, withOrigin, jsonBody)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"web-01"`) {
		t.Fatalf("doctor: %d %s", w.Code, w.Body)
	}
	if w := do(t, s, "POST", "/api/doctor", `{"account":"nope"}`, withCookie, withOrigin, jsonBody); w.Code != http.StatusNotFound {
		t.Fatalf("unknown account: %d", w.Code)
	}
	if w := do(t, s, "POST", "/api/doctor", `{"account":"acme-prod","resource":"nope"}`, withCookie, withOrigin, jsonBody); w.Code != http.StatusNotFound {
		t.Fatalf("unknown resource: %d", w.Code)
	}
}
