// Package ui serves Wayfinder's local web UI. It listens on 127.0.0.1 only
// and is locked to the browser that opened it:
//
//   - A random token is generated on every launch. Opening /?token=<token>
//     swaps it for an HttpOnly, SameSite=Strict cookie; every API call needs
//     that cookie.
//   - The Host header must be 127.0.0.1:<port> or localhost:<port>, which
//     stops DNS-rebinding attacks from other web pages.
//   - Requests that change anything must also carry a matching Origin
//     header, which stops cross-site requests from other tabs.
//
// The UI never sees credentials. It calls the same code as the CLI.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/magnuscloud/assets-wayfinder/internal/check"
	"github.com/magnuscloud/assets-wayfinder/internal/config"
	"github.com/magnuscloud/assets-wayfinder/internal/provider"
)

// DefaultPort is the UI's port unless --port says otherwise.
const DefaultPort = 9000

const cookieName = "wayfinder_session"

//go:embed static
var staticFiles embed.FS

// Server is the local UI.
type Server struct {
	Port int
	// Token authenticates the browser. NewToken makes one.
	Token string
	// Load reads the client files. It is called on every request, so edits
	// to client files show up on reload.
	Load func() (*config.Set, error)
	// Doctor runs the provider's checks.
	Doctor    func(ctx context.Context, t provider.Target) *check.Report
	Favorites *Favorites
	// Version is shown in the header.
	Version string
}

// NewToken returns a random 256-bit token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// URL is the address that logs the browser in.
func (s *Server) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d/?token=%s", s.Port, s.Token)
}

// Listen binds the loopback port. It fails if the port is taken, rather than
// silently picking another one.
func (s *Server) Listen() (net.Listener, error) {
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Port)))
	if err != nil {
		return nil, fmt.Errorf("cannot listen on 127.0.0.1:%d (is another Wayfinder UI running?): %w", s.Port, err)
	}
	return l, nil
}

// Serve runs until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler returns the HTTP handler with all security checks applied.
func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(staticFiles, "static")
	files := http.FileServer(http.FS(static))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/clients", s.handleClients)
	mux.HandleFunc("GET /api/favorites", s.handleGetFavorites)
	mux.HandleFunc("PUT /api/favorites", s.handlePutFavorites)
	mux.HandleFunc("POST /api/doctor", s.handleDoctor)
	mux.Handle("GET /", files)

	return s.guard(mux)
}

func (s *Server) guard(next http.Handler) http.Handler {
	allowedHosts := map[string]bool{
		"127.0.0.1:" + strconv.Itoa(s.Port): true,
		"localhost:" + strconv.Itoa(s.Port): true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

		if !allowedHosts[r.Host] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		// Swap the launch token for a cookie, then drop it from the URL.
		if tok := r.URL.Query().Get("token"); tok != "" && r.URL.Path == "/" {
			if !s.tokenOK(tok) {
				http.Error(w, "invalid or expired link; use the link printed by `wayfinder ui`", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name: cookieName, Value: s.Token, Path: "/",
				HttpOnly: true, SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}

		c, err := r.Cookie(cookieName)
		if err != nil || !s.tokenOK(c.Value) {
			http.Error(w, "not signed in to this Wayfinder UI; open the link printed by `wayfinder ui`", http.StatusUnauthorized)
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			origin := r.Header.Get("Origin")
			if !allowedHosts[trimScheme(origin)] {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(v string) bool {
	return s.Token != "" && subtle.ConstantTimeCompare([]byte(v), []byte(s.Token)) == 1
}

func trimScheme(origin string) string {
	const p = "http://"
	if len(origin) > len(p) && origin[:len(p)] == p {
		return origin[len(p):]
	}
	return ""
}

// API types. They carry no credentials.

type clientsResponse struct {
	Version string       `json:"version"`
	Clients []clientView `json:"clients"`
	Error   string       `json:"error,omitempty"`
}

type clientView struct {
	Client    string            `json:"client"`
	Auth      string            `json:"auth"`
	Accounts  []config.Account  `json:"accounts"`
	Resources []config.Resource `json:"resources"`
}

func (s *Server) handleClients(w http.ResponseWriter, _ *http.Request) {
	resp := clientsResponse{Version: s.Version, Clients: []clientView{}}
	set, err := s.Load()
	if err != nil {
		resp.Error = err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	for _, c := range set.Clients {
		resp.Clients = append(resp.Clients, clientView{
			Client: c.Client, Auth: c.Auth.Method, Accounts: c.Accounts, Resources: c.Resources,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetFavorites(w http.ResponseWriter, _ *http.Request) {
	favs, err := s.Favorites.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, favs)
}

func (s *Server) handlePutFavorites(w http.ResponseWriter, r *http.Request) {
	var favs []string
	if err := decode(r, &favs); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.Favorites.Save(favs); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, favs)
}

type doctorRequest struct {
	Account  string `json:"account"`
	Resource string `json:"resource,omitempty"`
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	var req doctorRequest
	if err := decode(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	set, err := s.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	client, account, err := set.FindAccount(req.Account)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	t := provider.Target{Client: client, Account: account}
	if req.Resource != "" {
		res, ok := client.Resource(account.Name, req.Resource)
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("no resource named %q in account %s", req.Resource, account.Name))
			return
		}
		t.Resource = &res
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	writeJSON(w, http.StatusOK, s.Doctor(ctx, t))
}

func decode(r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		return errors.New("Content-Type must be application/json")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
