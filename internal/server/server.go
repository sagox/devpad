package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagox/devpad/internal/detect"
	"github.com/sagox/devpad/internal/tools"
)

//go:embed web/*
var webFS embed.FS

const (
	defaultAddr         = "127.0.0.1:7890"
	maxRequestBodyBytes = 10 << 20 // 10 MB

	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)

// Config configures the zero-egress localhost HTTP server.
type Config struct {
	Addr        string // default "127.0.0.1:7890"
	AllowRemote bool   // default false; rejects non-loopback hosts unless true
	Version     string
}

// Server serves the embedded devpad web UI and local JSON tool APIs.
type Server struct {
	addr      string
	version   string
	token     string
	indexHTML []byte
	styleCSS  []byte
	appJS     []byte
	handler   http.Handler
}

// New validates configuration, loads embedded web assets, generates a per-process
// session token, and builds the HTTP handler with strict security controls.
func New(cfg Config) (*Server, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		addr = defaultAddr
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("server: invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return nil, fmt.Errorf("server: listen address %q must include a port", addr)
	}
	if !cfg.AllowRemote && !isLoopbackHost(host) {
		return nil, fmt.Errorf(
			"server: refusing to bind to non-loopback host %q in %q (pass --allow-remote to override)",
			host,
			addr,
		)
	}

	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return nil, fmt.Errorf("server: failed to generate session token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes[:])

	rawIndex, err := webFS.ReadFile("web/index.html")
	if err != nil {
		return nil, fmt.Errorf("server: failed to read embedded index.html: %w", err)
	}
	styleCSS, err := webFS.ReadFile("web/style.css")
	if err != nil {
		return nil, fmt.Errorf("server: failed to read embedded style.css: %w", err)
	}
	appJS, err := webFS.ReadFile("web/app.js")
	if err != nil {
		return nil, fmt.Errorf("server: failed to read embedded app.js: %w", err)
	}

	renderedIndex := bytes.ReplaceAll(rawIndex, []byte("__DEVPAD_TOKEN__"), []byte(token))

	version := strings.TrimSpace(cfg.Version)
	if version == "" {
		version = "dev"
	}

	s := &Server{
		addr:      addr,
		version:   version,
		token:     token,
		indexHTML: renderedIndex,
		styleCSS:  styleCSS,
		appJS:     appJS,
	}
	s.handler = withSecurityHeaders(s.routes())
	return s, nil
}

// Handler returns the root HTTP handler with security middleware applied.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Token returns the server's random per-session CSRF token.
func (s *Server) Token() string {
	return s.token
}

// ListenAndServe binds the configured TCP address, invokes onReady with the
// resolved base URL, and serves until ctx is cancelled, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context, onReady func(url string)) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("server: listen %s: %w", s.addr, err)
	}

	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	if onReady != nil {
		onReady("http://" + ln.Addr().String())
	}

	select {
	case err := <-serveErrCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdownErr := httpSrv.Shutdown(shutdownCtx)
		serveErr := <-serveErrCh
		if shutdownErr != nil {
			return shutdownErr
		}
		return serveErr
	}
}

func (s *Server) routes() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			s.serveAsset(w, r, "text/html; charset=utf-8", s.indexHTML)
		case "/style.css":
			s.serveAsset(w, r, "text/css; charset=utf-8", s.styleCSS)
		case "/app.js":
			s.serveAsset(w, r, "application/javascript; charset=utf-8", s.appJS)
		case "/api/health":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			writeJSON(w, http.StatusOK, healthResponse{
				Status:  "ok",
				Version: s.version,
				Offline: true,
				Addr:    s.addr,
			})
		case "/api/inspect":
			s.handleProtectedAPI(w, r, s.handleInspect)
		case "/api/jwt":
			s.handleProtectedAPI(w, r, s.handleJWT)
		case "/api/cert":
			s.handleProtectedAPI(w, r, s.handleCert)
		case "/api/json":
			s.handleProtectedAPI(w, r, s.handleJSON)
		case "/api/diff":
			s.handleProtectedAPI(w, r, s.handleDiff)
		case "/api/convert":
			s.handleProtectedAPI(w, r, s.handleConvert)
		case "/api/cron":
			s.handleProtectedAPI(w, r, s.handleCron)
		case "/api/regex":
			s.handleProtectedAPI(w, r, s.handleRegex)
		case "/api/time":
			s.handleProtectedAPI(w, r, s.handleTime)
		case "/api/codec":
			s.handleProtectedAPI(w, r, s.handleCodec)
		case "/api/url":
			s.handleProtectedAPI(w, r, s.handleURL)
		case "/api/hash":
			s.handleProtectedAPI(w, r, s.handleHash)
		case "/api/id":
			s.handleProtectedAPI(w, r, s.handleID)
		case "/api/cidr":
			s.handleProtectedAPI(w, r, s.handleCIDR)
		case "/api/text":
			s.handleProtectedAPI(w, r, s.handleText)
		case "/api/ref":
			s.handleProtectedAPI(w, r, s.handleRef)
		case "/api/mcp-inspect":
			s.handleProtectedAPI(w, r, s.handleMCPInspect)
		case "/api/sse":
			s.handleProtectedAPI(w, r, s.handleSSE)
		case "/api/tokens":
			s.handleProtectedAPI(w, r, s.handleTokens)
		case "/api/redact":
			s.handleProtectedAPI(w, r, s.handleRedact)
		case "/api/keygen":
			s.handleProtectedAPI(w, r, s.handleKeygen)
		case "/api/struct":
			s.handleProtectedAPI(w, r, s.handleStruct)
		default:
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "endpoint not found")
				return
			}
			http.NotFound(w, r)
		}
	})
}

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *Server) handleProtectedAPI(w http.ResponseWriter, r *http.Request, fn func(w http.ResponseWriter, r *http.Request)) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}

	if secFetch := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); secFetch != "" {
		if secFetch != "same-origin" && secFetch != "none" {
			writeError(w, http.StatusForbidden, "cross-site request blocked by Sec-Fetch-Site policy")
			return
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !isLoopbackHost(u.Hostname()) {
			writeError(w, http.StatusForbidden, "cross-origin request blocked")
			return
		}
	}

	gotToken := r.Header.Get("X-Devpad-Token")
	if subtle.ConstantTimeCompare([]byte(gotToken), []byte(s.token)) != 1 {
		writeError(w, http.StatusForbidden, "invalid or missing session token")
		return
	}

	fn(w, r)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

type errorResponse struct {
	Error string `json:"error"`
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Offline bool   `json:"offline"`
	Addr    string `json:"addr"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func writeMethodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, `{"error":"internal JSON encoding error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "request body is empty")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 10 MB limit")
			return false
		}
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "request body is empty")
			return false
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON request body: %v", err))
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 10 MB limit")
			return false
		}
		writeError(w, http.StatusBadRequest, "unexpected trailing data after JSON object")
		return false
	}
	return true
}

func (s *Server) handleInspect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Input) == "" {
		writeError(w, http.StatusBadRequest, "inspect: input is empty")
		return
	}
	res := detect.Inspect(req.Input, time.Now().UTC())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJWT(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token     string `json:"token"`
		Secret    string `json:"secret"`
		PublicKey string `json:"public_key"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.DecodeJWT(req.Token, req.Secret, req.PublicKey, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PEM string `json:"pem"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.InspectCert(req.PEM, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJSON(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input    string `json:"input"`
		Mode     string `json:"mode"`
		SortKeys bool   `json:"sort_keys"`
		Query    string `json:"query"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.ProcessJSON(req.Input, req.Mode, req.SortKeys, req.Query)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Left  string `json:"left"`
		Right string `json:"right"`
		Mode  string `json:"mode"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.Diff(req.Left, req.Right, req.Mode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleConvert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
		From  string `json:"from"`
		To    string `json:"to"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.ConvertFormat(req.Input, req.From, req.To)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCron(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Expr     string `json:"expr"`
		Count    int    `json:"count"`
		Timezone string `json:"timezone"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.ExplainCron(req.Expr, req.Count, req.Timezone, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRegex(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pattern     string `json:"pattern"`
		Input       string `json:"input"`
		Replace     string `json:"replace"`
		ReplaceMode bool   `json:"replace_mode"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.RunRegex(req.Pattern, req.Input, req.Replace, req.ReplaceMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTime(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input    string `json:"input"`
		Timezone string `json:"timezone"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.ParseTime(req.Input, req.Timezone, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCodec(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Codec string `json:"codec"`
		Op    string `json:"op"`
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.RunCodec(req.Codec, req.Op, req.Input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.ParseURL(req.Input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHash(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input   string `json:"input"`
		Key     string `json:"key"`
		Compare string `json:"compare"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res := tools.ComputeHashes(req.Input, req.Key, req.Compare)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleID(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Op    string `json:"op"`
		Kind  string `json:"kind"`
		Count int    `json:"count"`
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	op := strings.ToLower(strings.TrimSpace(req.Op))
	switch op {
	case "inspect":
		inspected, err := tools.InspectID(req.Input)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, &tools.IDResult{Inspected: inspected})
	case "", "generate":
		res, err := tools.GenerateIDs(req.Kind, req.Count, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported id operation %q: expected generate or inspect", req.Op))
	}
}

func (s *Server) handleCIDR(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR     string `json:"cidr"`
		Contains string `json:"contains"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.InspectCIDR(req.CIDR, req.Contains)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleText(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
		Op    string `json:"op"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.TransformText(req.Input, req.Op)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRef(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind  string `json:"kind"`
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "chmod":
		res, err := tools.ParseChmod(req.Input)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "http":
		res := tools.LookupHTTPStatus(req.Input)
		writeJSON(w, http.StatusOK, res)
	default:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported ref kind %q: expected chmod or http", req.Kind))
	}
}

func (s *Server) handleMCPInspect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.InspectMCP(req.Input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.DecodeSSE(req.Input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input string `json:"input"`
		Model string `json:"model"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.EstimateTokens(req.Input, req.Model)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRedact(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input      string `json:"input"`
		Style      string `json:"style"`
		KeepEmails bool   `json:"keep_emails"`
		KeepIPs    bool   `json:"keep_ips"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.RedactSecrets(req.Input, tools.RedactOptions{
		Style:      req.Style,
		KeepEmails: req.KeepEmails,
		KeepIPs:    req.KeepIPs,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleKeygen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind   string `json:"kind"`
		Prefix string `json:"prefix"`
		Length int    `json:"length"`
		Count  int    `json:"count"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.GenerateSecret(tools.KeygenOptions{
		Kind:   req.Kind,
		Prefix: req.Prefix,
		Length: req.Length,
		Count:  req.Count,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStruct(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Input  string `json:"input"`
		Target string `json:"target"`
		Name   string `json:"name"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := tools.JSONToTypes(req.Input, req.Target, req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

