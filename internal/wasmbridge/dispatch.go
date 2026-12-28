package wasmbridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sagox/devpad/internal/detect"
	"github.com/sagox/devpad/internal/tools"
)

const maxRequestBodyBytes = 10 << 20 // 10 MB

// Version is injected at build time for the browser WASM runtime.
var Version = "dev"

type errorResponse struct {
	Error string `json:"error"`
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Offline bool   `json:"offline"`
	Addr    string `json:"addr"`
}

// Dispatch routes a virtual /api/* request with a JSON body directly through
// devpad's Go tool and detection engines and returns an HTTP-equivalent status
// code and JSON response payload.
func Dispatch(path string, bodyJSON string, now time.Time) (statusCode int, responseJSON string) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	switch path {
	case "/api/health":
		return encodeJSON(http.StatusOK, healthResponse{
			Status:  "ok",
			Version: resolvedVersion(),
			Offline: true,
			Addr:    "browser-wasm",
		})
	case "/api/inspect":
		var req struct {
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		if strings.TrimSpace(req.Input) == "" {
			return encodeError(http.StatusBadRequest, "inspect: input is empty")
		}
		return encodeJSON(http.StatusOK, detect.Inspect(req.Input, now))
	case "/api/jwt":
		var req struct {
			Token     string `json:"token"`
			Secret    string `json:"secret"`
			PublicKey string `json:"public_key"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.DecodeJWT(req.Token, req.Secret, req.PublicKey, now)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/cert":
		var req struct {
			PEM string `json:"pem"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.InspectCert(req.PEM, now)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/json":
		var req struct {
			Input    string `json:"input"`
			Mode     string `json:"mode"`
			SortKeys bool   `json:"sort_keys"`
			Query    string `json:"query"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.ProcessJSON(req.Input, req.Mode, req.SortKeys, req.Query)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/diff":
		var req struct {
			Left  string `json:"left"`
			Right string `json:"right"`
			Mode  string `json:"mode"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.Diff(req.Left, req.Right, req.Mode)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/convert":
		var req struct {
			Input string `json:"input"`
			From  string `json:"from"`
			To    string `json:"to"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.ConvertFormat(req.Input, req.From, req.To)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/cron":
		var req struct {
			Expr     string `json:"expr"`
			Count    int    `json:"count"`
			Timezone string `json:"timezone"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.ExplainCron(req.Expr, req.Count, req.Timezone, now)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/regex":
		var req struct {
			Pattern     string `json:"pattern"`
			Input       string `json:"input"`
			Replace     string `json:"replace"`
			ReplaceMode bool   `json:"replace_mode"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.RunRegex(req.Pattern, req.Input, req.Replace, req.ReplaceMode)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/time":
		var req struct {
			Input    string `json:"input"`
			Timezone string `json:"timezone"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.ParseTime(req.Input, req.Timezone, now)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/codec":
		var req struct {
			Codec string `json:"codec"`
			Op    string `json:"op"`
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.RunCodec(req.Codec, req.Op, req.Input)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/url":
		var req struct {
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.ParseURL(req.Input)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/hash":
		var req struct {
			Input   string `json:"input"`
			Key     string `json:"key"`
			Compare string `json:"compare"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res := tools.ComputeHashes(req.Input, req.Key, req.Compare)
		return encodeJSON(http.StatusOK, res)
	case "/api/id":
		var req struct {
			Op    string `json:"op"`
			Kind  string `json:"kind"`
			Count int    `json:"count"`
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		op := strings.ToLower(strings.TrimSpace(req.Op))
		switch op {
		case "inspect":
			inspected, err := tools.InspectID(req.Input)
			if err != nil {
				return encodeError(http.StatusBadRequest, err.Error())
			}
			return encodeJSON(http.StatusOK, &tools.IDResult{Inspected: inspected})
		case "", "generate":
			res, err := tools.GenerateIDs(req.Kind, req.Count, now)
			if err != nil {
				return encodeError(http.StatusBadRequest, err.Error())
			}
			return encodeJSON(http.StatusOK, res)
		default:
			return encodeError(
				http.StatusBadRequest,
				fmt.Sprintf("unsupported id operation %q: expected generate or inspect", req.Op),
			)
		}
	case "/api/cidr":
		var req struct {
			CIDR     string `json:"cidr"`
			Contains string `json:"contains"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.InspectCIDR(req.CIDR, req.Contains)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/text":
		var req struct {
			Input string `json:"input"`
			Op    string `json:"op"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.TransformText(req.Input, req.Op)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/ref":
		var req struct {
			Kind  string `json:"kind"`
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		kind := strings.ToLower(strings.TrimSpace(req.Kind))
		switch kind {
		case "chmod":
			res, err := tools.ParseChmod(req.Input)
			if err != nil {
				return encodeError(http.StatusBadRequest, err.Error())
			}
			return encodeJSON(http.StatusOK, res)
		case "http":
			res := tools.LookupHTTPStatus(req.Input)
			return encodeJSON(http.StatusOK, res)
		default:
			return encodeError(
				http.StatusBadRequest,
				fmt.Sprintf("unsupported ref kind %q: expected chmod or http", req.Kind),
			)
		}
	case "/api/mcp-inspect":
		var req struct {
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.InspectMCP(req.Input)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/sse":
		var req struct {
			Input string `json:"input"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.DecodeSSE(req.Input)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/tokens":
		var req struct {
			Input string `json:"input"`
			Model string `json:"model"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.EstimateTokens(req.Input, req.Model)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/redact":
		var req struct {
			Input      string `json:"input"`
			Style      string `json:"style"`
			KeepEmails bool   `json:"keep_emails"`
			KeepIPs    bool   `json:"keep_ips"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.RedactSecrets(req.Input, tools.RedactOptions{
			Style:      req.Style,
			KeepEmails: req.KeepEmails,
			KeepIPs:    req.KeepIPs,
		})
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/keygen":
		var req struct {
			Kind   string `json:"kind"`
			Prefix string `json:"prefix"`
			Length int    `json:"length"`
			Count  int    `json:"count"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.GenerateSecret(tools.KeygenOptions{
			Kind:   req.Kind,
			Prefix: req.Prefix,
			Length: req.Length,
			Count:  req.Count,
		})
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	case "/api/struct":
		var req struct {
			Input  string `json:"input"`
			Target string `json:"target"`
			Name   string `json:"name"`
		}
		if code, errResp, ok := decodeJSON(bodyJSON, &req); !ok {
			return code, errResp
		}
		res, err := tools.JSONToTypes(req.Input, req.Target, req.Name)
		if err != nil {
			return encodeError(http.StatusBadRequest, err.Error())
		}
		return encodeJSON(http.StatusOK, res)
	default:
		return encodeError(http.StatusNotFound, "endpoint not found")
	}
}

func resolvedVersion() string {
	v := strings.TrimSpace(Version)
	if v == "" {
		return "dev"
	}
	return v
}

func decodeJSON(bodyJSON string, dst any) (int, string, bool) {
	if len(bodyJSON) > maxRequestBodyBytes {
		code, resp := encodeError(http.StatusRequestEntityTooLarge, "request body exceeds 10 MB limit")
		return code, resp, false
	}
	if strings.TrimSpace(bodyJSON) == "" {
		code, resp := encodeError(http.StatusBadRequest, "request body is empty")
		return code, resp, false
	}
	dec := json.NewDecoder(strings.NewReader(bodyJSON))
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			code, resp := encodeError(http.StatusBadRequest, "request body is empty")
			return code, resp, false
		}
		code, resp := encodeError(http.StatusBadRequest, fmt.Sprintf("invalid JSON request body: %v", err))
		return code, resp, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		code, resp := encodeError(http.StatusBadRequest, "unexpected trailing data after JSON object")
		return code, resp, false
	}
	return 0, "", true
}

func encodeError(status int, msg string) (int, string) {
	return encodeJSON(status, errorResponse{Error: msg})
}

func encodeJSON(status int, v any) (int, string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return http.StatusInternalServerError, `{"error":"internal JSON encoding error"}`
	}
	return status, strings.TrimSuffix(buf.String(), "\n")
}
