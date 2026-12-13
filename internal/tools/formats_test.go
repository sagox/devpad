package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONProcess(t *testing.T) {
	input := `{"z":1,"user":{"roles":[{"name":"admin"},{"name":"dev"}],"active":true},"a":"x<y>z"}`

	t.Run("format preserving key order", func(t *testing.T) {
		res, err := ProcessJSON(input, "format", false, "")
		if err != nil {
			t.Fatalf("ProcessJSON format: %v", err)
		}
		if !res.Valid {
			t.Fatalf("Valid = false")
		}
		zIdx := strings.Index(res.Output, `"z"`)
		aIdx := strings.Index(res.Output, `"a"`)
		if zIdx < 0 || aIdx < 0 || zIdx > aIdx {
			t.Errorf("expected original key order (z before a), got:\n%s", res.Output)
		}
		if res.Stats.Type != "object" || res.Stats.Keys != 7 || res.Stats.Depth != 4 {
			t.Errorf("unexpected stats: %+v", res.Stats)
		}
		if res.Stats.MinifiedBytes != len(input) {
			t.Errorf("MinifiedBytes = %d, want %d", res.Stats.MinifiedBytes, len(input))
		}
	})

	t.Run("format sorted keys without HTML escaping", func(t *testing.T) {
		res, err := ProcessJSON(input, "format", true, "")
		if err != nil {
			t.Fatalf("ProcessJSON sort: %v", err)
		}
		aIdx := strings.Index(res.Output, `"a"`)
		zIdx := strings.Index(res.Output, `"z"`)
		if aIdx < 0 || zIdx < 0 || aIdx > zIdx {
			t.Errorf("expected sorted keys (a before z), got:\n%s", res.Output)
		}
		if !strings.Contains(res.Output, `"x<y>z"`) {
			t.Errorf("HTML characters should not be escaped, got:\n%s", res.Output)
		}
	})

	t.Run("minify", func(t *testing.T) {
		pretty := "{\n  \"b\": 2,\n  \"a\": 1\n}"
		res, err := ProcessJSON(pretty, "minify", true, "")
		if err != nil {
			t.Fatalf("ProcessJSON minify: %v", err)
		}
		if res.Output != `{"a":1,"b":2}` {
			t.Errorf("Output = %q, want %q", res.Output, `{"a":1,"b":2}`)
		}
	})

	t.Run("query paths", func(t *testing.T) {
		res, err := ProcessJSON(input, "query", false, "user.roles[0].name")
		if err != nil {
			t.Fatalf("query user.roles[0].name: %v", err)
		}
		if res.Output != `"admin"` {
			t.Errorf("Output = %q, want %q", res.Output, `"admin"`)
		}

		res2, err := ProcessJSON(input, "query", false, "$.user.roles[1].name")
		if err != nil {
			t.Fatalf("query $.user.roles[1].name: %v", err)
		}
		if res2.Output != `"dev"` {
			t.Errorf("Output = %q, want %q", res2.Output, `"dev"`)
		}

		arrInput := `[{"id":10},{"id":20}]`
		res3, err := ProcessJSON(arrInput, "query", false, "[0].id")
		if err != nil {
			t.Fatalf("query [0].id: %v", err)
		}
		if res3.Output != "10" {
			t.Errorf("Output = %q, want 10", res3.Output)
		}

		quotedKeyJSON := `{"a.b":{"c":42}}`
		res4, err := ProcessJSON(quotedKeyJSON, "query", false, `["a.b"].c`)
		if err != nil {
			t.Fatalf("query quoted key: %v", err)
		}
		if res4.Output != "42" {
			t.Errorf("Output = %q, want 42", res4.Output)
		}
	})

	t.Run("error cases", func(t *testing.T) {
		errs := []struct {
			input, mode, query string
		}{
			{"", "format", ""},
			{"{bad", "format", ""},
			{`{"a":1} {"b":2}`, "format", ""},
			{input, "bogus", ""},
			{input, "query", "user.missing"},
			{input, "query", "user.roles[9]"},
			{input, "query", "user.roles["},
			{input, "query", "user.active.foo"},
		}
		for _, tc := range errs {
			if _, err := ProcessJSON(tc.input, tc.mode, false, tc.query); err == nil {
				t.Errorf("expected error for %+v", tc)
			}
		}
	})
}

func TestDiff(t *testing.T) {
	t.Run("structural JSON diff ignores key order", func(t *testing.T) {
		left := `{"b": 2, "a": {"x": 1, "y": 1.0}}`
		right := `{"a": {"y": 1, "x": 1}, "b": 2}`
		res, err := Diff(left, right, "auto")
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if res.ModeUsed != "json" {
			t.Errorf("ModeUsed = %q, want json", res.ModeUsed)
		}
		if !res.Equal {
			t.Errorf("expected Equal=true, got changes: %+v", res.Changes)
		}
		if res.Unified != "" {
			t.Errorf("expected empty Unified for equal JSON, got:\n%s", res.Unified)
		}
	})

	t.Run("structural JSON diff nested changes and arrays", func(t *testing.T) {
		left := `{
			"service": "auth",
			"config": {"timeout": 5, "retries": 2},
			"items": ["a", "b", "c"]
		}`
		right := `{
			"service": "auth",
			"config": {"timeout": 10, "tls": true},
			"items": ["a", "b", "x", "d"]
		}`
		res, err := Diff(left, right, "json")
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if res.Equal || res.ModeUsed != "json" {
			t.Fatalf("unexpected result: Equal=%v ModeUsed=%s", res.Equal, res.ModeUsed)
		}
		if res.Stats.Added != 2 || res.Stats.Removed != 1 || res.Stats.Changed != 2 {
			t.Errorf("Stats = %+v, want Added:2 Removed:1 Changed:2", res.Stats)
		}

		byPath := make(map[string]DiffChange)
		for _, ch := range res.Changes {
			byPath[ch.Path] = ch
		}
		if ch, ok := byPath["$.config.timeout"]; !ok || ch.Op != "changed" {
			t.Errorf("missing/wrong $.config.timeout change: %+v", byPath)
		}
		if ch, ok := byPath["$.config.retries"]; !ok || ch.Op != "removed" {
			t.Errorf("missing/wrong $.config.retries change: %+v", byPath)
		}
		if ch, ok := byPath["$.config.tls"]; !ok || ch.Op != "added" {
			t.Errorf("missing/wrong $.config.tls change: %+v", byPath)
		}
		if ch, ok := byPath["$.items[2]"]; !ok || ch.Op != "changed" {
			t.Errorf("missing/wrong $.items[2] change: %+v", byPath)
		}
		if ch, ok := byPath["$.items[3]"]; !ok || ch.Op != "added" {
			t.Errorf("missing/wrong $.items[3] change: %+v", byPath)
		}
		if !strings.Contains(res.Unified, "@@") || !strings.Contains(res.Unified, `-    "retries": 2`) {
			t.Errorf("unexpected Unified diff:\n%s", res.Unified)
		}
	})

	t.Run("text LCS unified diff", func(t *testing.T) {
		left := "line1\nline2\nline3\nline4\nline5\n"
		right := "line1\nline2\nline3-edited\nline4\nline5\nline6\n"
		res, err := Diff(left, right, "auto")
		if err != nil {
			t.Fatalf("Diff text: %v", err)
		}
		if res.ModeUsed != "text" {
			t.Errorf("ModeUsed = %q, want text", res.ModeUsed)
		}
		if res.Equal {
			t.Errorf("expected Equal=false")
		}
		if res.Stats.Removed != 1 || res.Stats.Added != 2 {
			t.Errorf("Stats = %+v, want Removed:1 Added:2", res.Stats)
		}
		if !strings.Contains(res.Unified, "--- left") || !strings.Contains(res.Unified, "+++ right") ||
			!strings.Contains(res.Unified, "-line3") || !strings.Contains(res.Unified, "+line3-edited") ||
			!strings.Contains(res.Unified, "+line6") {
			t.Errorf("unexpected unified output:\n%s", res.Unified)
		}
	})

	t.Run("text empty to nonempty hunk header", func(t *testing.T) {
		res, err := Diff("", "hello\nworld", "text")
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if !strings.Contains(res.Unified, "@@ -0,0 +1,2 @@") {
			t.Errorf("expected @@ -0,0 +1,2 @@, got:\n%s", res.Unified)
		}
	})

	t.Run("explicit json mode rejects non-json", func(t *testing.T) {
		if _, err := Diff("not json", `{"a":1}`, "json"); err == nil {
			t.Errorf("expected error for invalid left JSON")
		}
		if _, err := Diff(`{"a":1}`, "not json", "json"); err == nil {
			t.Errorf("expected error for invalid right JSON")
		}
		if _, err := Diff("a", "b", "unknown"); err == nil {
			t.Errorf("expected error for unknown mode")
		}
	})
}

func TestConvertFormat(t *testing.T) {
	jsonSrc := `{
  "app": {
    "name": "devpad",
    "port": 8080,
    "tls": true
  },
  "tags": ["cli", "web"],
  "servers": [
    {"host": "10.0.0.1", "weight": 10},
    {"host": "10.0.0.2", "weight": 20}
  ]
}`

	// JSON -> YAML (auto-detected)
	toYAML, err := ConvertFormat(jsonSrc, "auto", "yaml")
	if err != nil {
		t.Fatalf("JSON->YAML: %v", err)
	}
	if toYAML.FromDetected != "json" || toYAML.To != "yaml" {
		t.Errorf("unexpected metadata: %+v", toYAML)
	}

	// YAML -> TOML (auto-detected)
	toTOML, err := ConvertFormat(toYAML.Output, "auto", "toml")
	if err != nil {
		t.Fatalf("YAML->TOML: %v", err)
	}
	if toTOML.FromDetected != "yaml" || toTOML.To != "toml" {
		t.Errorf("unexpected metadata: %+v", toTOML)
	}

	// TOML -> JSON (auto-detected)
	backToJSON, err := ConvertFormat(toTOML.Output, "auto", "json")
	if err != nil {
		t.Fatalf("TOML->JSON: %v", err)
	}
	if backToJSON.FromDetected != "toml" || backToJSON.To != "json" {
		t.Errorf("unexpected metadata: %+v", backToJSON)
	}

	// Verify semantic round-trip equality via Diff
	diffRes, err := Diff(jsonSrc, backToJSON.Output, "json")
	if err != nil {
		t.Fatalf("Diff round-trip: %v", err)
	}
	if !diffRes.Equal {
		t.Errorf("round-trip JSON->YAML->TOML->JSON differed:\n%s\nchanges: %+v", diffRes.Unified, diffRes.Changes)
	}

	t.Run("YAML non-string map keys normalize cleanly", func(t *testing.T) {
		yamlInput := "ports:\n  80: http\n  443: https\n"
		res, err := ConvertFormat(yamlInput, "yaml", "json")
		if err != nil {
			t.Fatalf("ConvertFormat YAML->JSON: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(res.Output), &parsed); err != nil {
			t.Fatalf("result invalid JSON: %v\n%s", err, res.Output)
		}
		ports := parsed["ports"].(map[string]any)
		if ports["80"] != "http" || ports["443"] != "https" {
			t.Errorf("unexpected normalized ports: %+v", ports)
		}
	})

	t.Run("top-level JSON array to TOML returns clear error", func(t *testing.T) {
		_, err := ConvertFormat(`[1, 2, 3]`, "json", "toml")
		if err == nil {
			t.Fatalf("expected error converting top-level array to TOML")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "top-level") {
			t.Errorf("expected clear top-level error message, got: %v", err)
		}
	})

	t.Run("error cases", func(t *testing.T) {
		if _, err := ConvertFormat("", "auto", "json"); err == nil {
			t.Errorf("expected error for empty input")
		}
		if _, err := ConvertFormat(`{"a":1}`, "json", "xml"); err == nil {
			t.Errorf("expected error for unsupported target format")
		}
		if _, err := ConvertFormat(`{"a":1}`, "ini", "json"); err == nil {
			t.Errorf("expected error for unsupported source format")
		}
		if _, err := ConvertFormat(`{"a":1`, "json", "yaml"); err == nil {
			t.Errorf("expected error for invalid JSON")
		}
	})
}
