package tools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

// JSONStats summarizes structural metrics of a JSON document.
type JSONStats struct {
	Bytes         int    `json:"bytes"`
	MinifiedBytes int    `json:"minified_bytes"`
	Keys          int    `json:"keys"`
	Depth         int    `json:"depth"`
	Type          string `json:"type"`
}

// JSONResult contains formatted, minified, or queried JSON output and stats.
type JSONResult struct {
	Output string    `json:"output"`
	Valid  bool      `json:"valid"`
	Stats  JSONStats `json:"stats"`
}

// ProcessJSON validates JSON input and formats, minifies, or queries it.
// Supported modes: "format" (default), "minify", "query".
func ProcessJSON(input string, mode string, sortKeys bool, query string) (*JSONResult, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("json: input is empty")
	}

	val, err := parseSingleJSON(trimmed)
	if err != nil {
		return nil, fmt.Errorf("json: invalid JSON: %w", err)
	}

	var compactBuf bytes.Buffer
	if err := json.Compact(&compactBuf, []byte(trimmed)); err != nil {
		return nil, fmt.Errorf("json: failed to compact JSON: %w", err)
	}

	keys, depth := computeJSONMetrics(val)
	stats := JSONStats{
		Bytes:         len(input),
		MinifiedBytes: compactBuf.Len(),
		Keys:          keys,
		Depth:         depth,
		Type:          jsonTypeName(val),
	}

	effectiveMode := strings.ToLower(strings.TrimSpace(mode))
	if effectiveMode == "" {
		if strings.TrimSpace(query) != "" {
			effectiveMode = "query"
		} else {
			effectiveMode = "format"
		}
	}

	var output string
	switch effectiveMode {
	case "format":
		if sortKeys {
			output, err = marshalJSON(val, true)
		} else {
			var indentBuf bytes.Buffer
			err = json.Indent(&indentBuf, []byte(trimmed), "", "  ")
			output = indentBuf.String()
		}
		if err != nil {
			return nil, fmt.Errorf("json: format failed: %w", err)
		}

	case "minify":
		if sortKeys {
			output, err = marshalJSON(val, false)
			if err != nil {
				return nil, fmt.Errorf("json: minify failed: %w", err)
			}
		} else {
			output = compactBuf.String()
		}

	case "query":
		queried, qErr := queryJSONValue(val, query)
		if qErr != nil {
			return nil, qErr
		}
		output, err = marshalJSON(queried, true)
		if err != nil {
			return nil, fmt.Errorf("json: failed to marshal query result: %w", err)
		}

	default:
		return nil, fmt.Errorf("json: unsupported mode %q (expected format, minify, or query)", mode)
	}

	return &JSONResult{
		Output: output,
		Valid:  true,
		Stats:  stats,
	}, nil
}

func parseSingleJSON(s string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("unexpected trailing JSON content")
		}
		return nil, err
	}
	return val, nil
}

func marshalJSON(val any, pretty bool) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(val); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func computeJSONMetrics(val any) (keys int, depth int) {
	switch v := val.(type) {
	case map[string]any:
		keys = len(v)
		maxChild := 0
		for _, child := range v {
			ck, cd := computeJSONMetrics(child)
			keys += ck
			if cd > maxChild {
				maxChild = cd
			}
		}
		return keys, 1 + maxChild
	case []any:
		maxChild := 0
		for _, child := range v {
			ck, cd := computeJSONMetrics(child)
			keys += ck
			if cd > maxChild {
				maxChild = cd
			}
		}
		return keys, 1 + maxChild
	default:
		return 0, 0
	}
}

func jsonTypeName(val any) string {
	switch val.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case json.Number, float64, int, int64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", val)
	}
}

type pathStep struct {
	isIndex bool
	key     string
	index   int
}

func parseJSONPath(query string) ([]pathStep, error) {
	q := strings.TrimSpace(query)
	if q == "" || q == "$" {
		return nil, nil
	}
	if strings.HasPrefix(q, "$.") {
		q = q[2:]
	} else if strings.HasPrefix(q, "$[") {
		q = q[1:]
	} else if strings.HasPrefix(q, "$") {
		return nil, fmt.Errorf("json query: invalid path near '$' in %q", query)
	}

	if q == "" {
		return nil, fmt.Errorf("json query: trailing '.' in %q", query)
	}

	var steps []pathStep
	i := 0
	n := len(q)
	for i < n {
		switch q[i] {
		case '.':
			i++
			if i >= n {
				return nil, fmt.Errorf("json query: trailing '.' in %q", query)
			}
			if q[i] == '.' || q[i] == '[' {
				return nil, fmt.Errorf("json query: empty segment in %q", query)
			}
			start := i
			for i < n && q[i] != '.' && q[i] != '[' {
				if q[i] == ']' {
					return nil, fmt.Errorf("json query: unexpected ']' in %q", query)
				}
				i++
			}
			steps = append(steps, pathStep{key: q[start:i]})

		case '[':
			i++ // skip '['
			if i >= n {
				return nil, fmt.Errorf("json query: unclosed '[' in %q", query)
			}
			if q[i] == '"' || q[i] == '\'' {
				quote := q[i]
				i++
				var sb strings.Builder
				closed := false
				for i < n {
					if q[i] == '\\' && i+1 < n {
						i++
						sb.WriteByte(q[i])
						i++
						continue
					}
					if q[i] == quote {
						closed = true
						i++
						break
					}
					sb.WriteByte(q[i])
					i++
				}
				if !closed || i >= n || q[i] != ']' {
					return nil, fmt.Errorf("json query: malformed quoted key in %q", query)
				}
				i++ // skip ']'
				steps = append(steps, pathStep{key: sb.String()})
			} else {
				closeIdx := strings.IndexByte(q[i:], ']')
				if closeIdx < 0 {
					return nil, fmt.Errorf("json query: unclosed '[' in %q", query)
				}
				idxStr := strings.TrimSpace(q[i : i+closeIdx])
				if idxStr == "" {
					return nil, fmt.Errorf("json query: empty bracket index in %q", query)
				}
				idx, err := strconv.Atoi(idxStr)
				if err != nil || idx < 0 {
					return nil, fmt.Errorf("json query: invalid array index %q in %q", idxStr, query)
				}
				i += closeIdx + 1
				steps = append(steps, pathStep{isIndex: true, index: idx})
			}

		default:
			if len(steps) > 0 {
				return nil, fmt.Errorf("json query: expected '.' or '[' before %q in %q", q[i:], query)
			}
			start := i
			for i < n && q[i] != '.' && q[i] != '[' {
				if q[i] == ']' {
					return nil, fmt.Errorf("json query: unexpected ']' in %q", query)
				}
				i++
			}
			steps = append(steps, pathStep{key: q[start:i]})
		}
	}

	return steps, nil
}

func queryJSONValue(root any, query string) (any, error) {
	steps, err := parseJSONPath(query)
	if err != nil {
		return nil, err
	}
	cur := root
	traversed := "$"
	for _, st := range steps {
		if st.isIndex {
			arr, ok := cur.([]any)
			if !ok {
				return nil, fmt.Errorf("json query: cannot index %s at %s (expected array)", jsonTypeName(cur), traversed)
			}
			if st.index >= len(arr) {
				return nil, fmt.Errorf("json query: index %d out of bounds (len %d) at %s", st.index, len(arr), traversed)
			}
			cur = arr[st.index]
			traversed += fmt.Sprintf("[%d]", st.index)
		} else {
			obj, ok := cur.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("json query: cannot access key %q on %s at %s", st.key, jsonTypeName(cur), traversed)
			}
			next, exists := obj[st.key]
			if !exists {
				return nil, fmt.Errorf("json query: key %q not found at %s", st.key, traversed)
			}
			cur = next
			traversed = appendPathKey(traversed, st.key)
		}
	}
	return cur, nil
}

func appendPathKey(base, key string) string {
	if key != "" && isSimpleIdent(key) {
		return base + "." + key
	}
	return base + "[" + strconv.Quote(key) + "]"
}

func isSimpleIdent(s string) bool {
	for i, r := range s {
		if i == 0 {
			if !unicode.IsLetter(r) && r != '_' {
				return false
			}
		} else if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// DiffChange represents a single structural or line-level difference.
type DiffChange struct {
	Path   string `json:"path"`
	Op     string `json:"op"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

// DiffStats summarizes the count of additions, removals, and modifications.
type DiffStats struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	Changed int `json:"changed"`
}

// DiffResult contains the outcome of comparing two inputs.
type DiffResult struct {
	ModeUsed string       `json:"mode_used"`
	Equal    bool         `json:"equal"`
	Changes  []DiffChange `json:"changes"`
	Unified  string       `json:"unified"`
	Stats    DiffStats    `json:"stats"`
}

// Diff compares left and right inputs using structural JSON diff or LCS text diff.
// mode may be "auto" (default), "json", or "text".
func Diff(left, right, mode string) (*DiffResult, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "auto"
	}

	switch m {
	case "auto":
		lTrim := strings.TrimSpace(left)
		rTrim := strings.TrimSpace(right)
		if lTrim != "" && rTrim != "" {
			if lVal, lErr := parseSingleJSON(lTrim); lErr == nil {
				if rVal, rErr := parseSingleJSON(rTrim); rErr == nil {
					return diffJSONValues(lVal, rVal)
				}
			}
		}
		return diffText(left, right), nil

	case "json":
		lTrim := strings.TrimSpace(left)
		rTrim := strings.TrimSpace(right)
		if lTrim == "" {
			return nil, errors.New("diff: left input is empty (expected JSON)")
		}
		if rTrim == "" {
			return nil, errors.New("diff: right input is empty (expected JSON)")
		}
		lVal, err := parseSingleJSON(lTrim)
		if err != nil {
			return nil, fmt.Errorf("diff: left input is not valid JSON: %w", err)
		}
		rVal, err := parseSingleJSON(rTrim)
		if err != nil {
			return nil, fmt.Errorf("diff: right input is not valid JSON: %w", err)
		}
		return diffJSONValues(lVal, rVal)

	case "text":
		return diffText(left, right), nil

	default:
		return nil, fmt.Errorf("diff: unsupported mode %q (expected auto, json, or text)", mode)
	}
}

func diffJSONValues(left, right any) (*DiffResult, error) {
	changes := make([]DiffChange, 0)
	var stats DiffStats
	walkJSONDiff("$", left, right, &changes, &stats)

	equal := len(changes) == 0
	unified := ""
	if !equal {
		lCanon, err := marshalJSON(left, true)
		if err != nil {
			return nil, fmt.Errorf("diff: failed to canonicalize left JSON: %w", err)
		}
		rCanon, err := marshalJSON(right, true)
		if err != nil {
			return nil, fmt.Errorf("diff: failed to canonicalize right JSON: %w", err)
		}
		unified, _, _ = buildUnifiedDiff("left.json", "right.json", splitDiffLines(lCanon), splitDiffLines(rCanon))
	}

	return &DiffResult{
		ModeUsed: "json",
		Equal:    equal,
		Changes:  changes,
		Unified:  unified,
		Stats:    stats,
	}, nil
}

func walkJSONDiff(path string, left, right any, changes *[]DiffChange, stats *DiffStats) {
	lObj, lIsObj := left.(map[string]any)
	rObj, rIsObj := right.(map[string]any)
	if lIsObj && rIsObj {
		keySet := make(map[string]struct{}, len(lObj)+len(rObj))
		for k := range lObj {
			keySet[k] = struct{}{}
		}
		for k := range rObj {
			keySet[k] = struct{}{}
		}
		keys := make([]string, 0, len(keySet))
		for k := range keySet {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			childPath := appendPathKey(path, k)
			lv, lok := lObj[k]
			rv, rok := rObj[k]
			switch {
			case !lok:
				*changes = append(*changes, DiffChange{Path: childPath, Op: "added", After: rv})
				stats.Added++
			case !rok:
				*changes = append(*changes, DiffChange{Path: childPath, Op: "removed", Before: lv})
				stats.Removed++
			default:
				walkJSONDiff(childPath, lv, rv, changes, stats)
			}
		}
		return
	}

	lArr, lIsArr := left.([]any)
	rArr, rIsArr := right.([]any)
	if lIsArr && rIsArr {
		minLen := len(lArr)
		if len(rArr) < minLen {
			minLen = len(rArr)
		}
		for i := 0; i < minLen; i++ {
			walkJSONDiff(fmt.Sprintf("%s[%d]", path, i), lArr[i], rArr[i], changes, stats)
		}
		for i := minLen; i < len(rArr); i++ {
			*changes = append(*changes, DiffChange{
				Path:  fmt.Sprintf("%s[%d]", path, i),
				Op:    "added",
				After: rArr[i],
			})
			stats.Added++
		}
		for i := minLen; i < len(lArr); i++ {
			*changes = append(*changes, DiffChange{
				Path:   fmt.Sprintf("%s[%d]", path, i),
				Op:     "removed",
				Before: lArr[i],
			})
			stats.Removed++
		}
		return
	}

	if jsonValuesEqual(left, right) {
		return
	}

	*changes = append(*changes, DiffChange{
		Path:   path,
		Op:     "changed",
		Before: left,
		After:  right,
	})
	stats.Changed++
}

func jsonValuesEqual(a, b any) bool {
	if aNum, ok := a.(json.Number); ok {
		bNum, ok2 := b.(json.Number)
		if !ok2 {
			return false
		}
		if aNum.String() == bNum.String() {
			return true
		}
		ra, okA := new(big.Rat).SetString(aNum.String())
		rb, okB := new(big.Rat).SetString(bNum.String())
		if okA && okB {
			return ra.Cmp(rb) == 0
		}
		return false
	}
	return reflect.DeepEqual(a, b)
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	return strings.Split(norm, "\n")
}

func diffText(left, right string) *DiffResult {
	if left == right {
		return &DiffResult{
			ModeUsed: "text",
			Equal:    true,
			Changes:  []DiffChange{},
			Unified:  "",
			Stats:    DiffStats{},
		}
	}

	lLines := splitDiffLines(left)
	rLines := splitDiffLines(right)
	// Preserve trailing-newline-only difference if lines match after TrimSuffix
	if len(lLines) == len(rLines) {
		same := true
		for i := range lLines {
			if lLines[i] != rLines[i] {
				same = false
				break
			}
		}
		if same {
			lLines = strings.Split(strings.ReplaceAll(left, "\r\n", "\n"), "\n")
			rLines = strings.Split(strings.ReplaceAll(right, "\r\n", "\n"), "\n")
		}
	}

	unified, changes, stats := buildUnifiedDiff("left", "right", lLines, rLines)
	return &DiffResult{
		ModeUsed: "text",
		Equal:    len(changes) == 0,
		Changes:  changes,
		Unified:  unified,
		Stats:    stats,
	}
}

type diffOpKind uint8

const (
	opKeep diffOpKind = iota
	opRemove
	opAdd
)

type lineOp struct {
	kind      diffOpKind
	text      string
	leftLine  int
	rightLine int
}

func buildUnifiedDiff(leftName, rightName string, leftLines, rightLines []string) (string, []DiffChange, DiffStats) {
	ops := computeLCSOps(leftLines, rightLines)

	changes := make([]DiffChange, 0)
	var stats DiffStats
	for _, op := range ops {
		switch op.kind {
		case opRemove:
			changes = append(changes, DiffChange{
				Path:   fmt.Sprintf("line:%d", op.leftLine),
				Op:     "removed",
				Before: op.text,
			})
			stats.Removed++
		case opAdd:
			changes = append(changes, DiffChange{
				Path:  fmt.Sprintf("line:%d", op.rightLine),
				Op:    "added",
				After: op.text,
			})
			stats.Added++
		}
	}

	if len(changes) == 0 {
		return "", changes, stats
	}

	const contextLines = 3
	type hunkRange struct {
		start int
		end   int
	}

	var hunks []hunkRange
	for i, op := range ops {
		if op.kind == opKeep {
			continue
		}
		s := i - contextLines
		if s < 0 {
			s = 0
		}
		e := i + contextLines + 1
		if e > len(ops) {
			e = len(ops)
		}
		if len(hunks) > 0 && s <= hunks[len(hunks)-1].end {
			hunks[len(hunks)-1].end = e
		} else {
			hunks = append(hunks, hunkRange{start: s, end: e})
		}
	}

	var sb strings.Builder
	sb.WriteString("--- ")
	sb.WriteString(leftName)
	sb.WriteByte('\n')
	sb.WriteString("+++ ")
	sb.WriteString(rightName)
	sb.WriteByte('\n')

	for _, h := range hunks {
		lStart, rStart := 0, 0
		lCount, rCount := 0, 0
		for j := h.start; j < h.end; j++ {
			op := ops[j]
			switch op.kind {
			case opKeep:
				if lCount == 0 {
					lStart = op.leftLine
				}
				if rCount == 0 {
					rStart = op.rightLine
				}
				lCount++
				rCount++
			case opRemove:
				if lCount == 0 {
					lStart = op.leftLine
				}
				lCount++
			case opAdd:
				if rCount == 0 {
					rStart = op.rightLine
				}
				rCount++
			}
		}
		if lCount == 0 {
			lStart = ops[h.start].leftLine - 1
		}
		if rCount == 0 {
			rStart = ops[h.start].rightLine - 1
		}

		sb.WriteString(fmt.Sprintf("@@ -%d,%d +%d,%d @@\n", lStart, lCount, rStart, rCount))
		for j := h.start; j < h.end; j++ {
			op := ops[j]
			switch op.kind {
			case opKeep:
				sb.WriteByte(' ')
			case opRemove:
				sb.WriteByte('-')
			case opAdd:
				sb.WriteByte('+')
			}
			sb.WriteString(op.text)
			sb.WriteByte('\n')
		}
	}

	return strings.TrimRight(sb.String(), "\n"), changes, stats
}

func computeLCSOps(a, b []string) []lineOp {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	var ops []lineOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, lineOp{
			kind:      opKeep,
			text:      a[i],
			leftLine:  i + 1,
			rightLine: i + 1,
		})
	}

	aMid := a[prefix : len(a)-suffix]
	bMid := b[prefix : len(b)-suffix]
	m, n := len(aMid), len(bMid)

	// Guard against excessive memory on huge files by falling back to a direct replace hunk.
	if m*n > 4_000_000 {
		for i, line := range aMid {
			ops = append(ops, lineOp{
				kind:      opRemove,
				text:      line,
				leftLine:  prefix + i + 1,
				rightLine: prefix + 1,
			})
		}
		for j, line := range bMid {
			ops = append(ops, lineOp{
				kind:      opAdd,
				text:      line,
				leftLine:  prefix + m + 1,
				rightLine: prefix + j + 1,
			})
		}
	} else {
		dp := make([][]int, m+1)
		for i := range dp {
			dp[i] = make([]int, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if aMid[i] == bMid[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}

		i, j := 0, 0
		for i < m || j < n {
			if i < m && j < n && aMid[i] == bMid[j] {
				ops = append(ops, lineOp{
					kind:      opKeep,
					text:      aMid[i],
					leftLine:  prefix + i + 1,
					rightLine: prefix + j + 1,
				})
				i++
				j++
			} else if j == n || (i < m && dp[i+1][j] >= dp[i][j+1]) {
				ops = append(ops, lineOp{
					kind:      opRemove,
					text:      aMid[i],
					leftLine:  prefix + i + 1,
					rightLine: prefix + j + 1,
				})
				i++
			} else {
				ops = append(ops, lineOp{
					kind:      opAdd,
					text:      bMid[j],
					leftLine:  prefix + i + 1,
					rightLine: prefix + j + 1,
				})
				j++
			}
		}
	}

	aTailStart := len(a) - suffix
	bTailStart := len(b) - suffix
	for i := 0; i < suffix; i++ {
		ops = append(ops, lineOp{
			kind:      opKeep,
			text:      a[aTailStart+i],
			leftLine:  aTailStart + i + 1,
			rightLine: bTailStart + i + 1,
		})
	}

	return ops
}

// ConvertResult contains the converted document and detected source format.
type ConvertResult struct {
	FromDetected string `json:"from_detected"`
	To           string `json:"to"`
	Output       string `json:"output"`
}

// ConvertFormat converts structured data between JSON, YAML, and TOML.
// from may be "auto" (default), "json", "yaml"/"yml", or "toml".
// to may be "json", "yaml"/"yml", or "toml".
func ConvertFormat(input, from, to string) (*ConvertResult, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("convert: input is empty")
	}

	srcFmt := normalizeFormatName(from)
	if srcFmt == "" {
		srcFmt = "auto"
	}
	dstFmt := normalizeFormatName(to)
	if dstFmt == "" {
		return nil, errors.New("convert: target format 'to' is required (json, yaml, or toml)")
	}
	if dstFmt != "json" && dstFmt != "yaml" && dstFmt != "toml" {
		return nil, fmt.Errorf("convert: unsupported target format %q (expected json, yaml, or toml)", to)
	}

	var val any
	var detected string

	switch srcFmt {
	case "auto":
		var err error
		val, detected, err = detectAndParseFormat(trimmed)
		if err != nil {
			return nil, err
		}
	case "json":
		v, err := parseSingleJSON(trimmed)
		if err != nil {
			return nil, fmt.Errorf("convert: invalid JSON input: %w", err)
		}
		val = v
		detected = "json"
	case "yaml":
		v, err := parseYAMLValue(trimmed)
		if err != nil {
			return nil, fmt.Errorf("convert: invalid YAML input: %w", err)
		}
		val = v
		detected = "yaml"
	case "toml":
		var m map[string]any
		if err := toml.Unmarshal([]byte(trimmed), &m); err != nil {
			return nil, fmt.Errorf("convert: invalid TOML input: %w", err)
		}
		val = m
		detected = "toml"
	default:
		return nil, fmt.Errorf("convert: unsupported source format %q (expected auto, json, yaml, or toml)", from)
	}

	val = normalizeValue(val)

	var output string
	var err error
	switch dstFmt {
	case "json":
		output, err = marshalJSON(val, true)
		if err != nil {
			return nil, fmt.Errorf("convert: failed to encode JSON: %w", err)
		}
	case "yaml":
		b, yErr := yaml.Marshal(val)
		if yErr != nil {
			return nil, fmt.Errorf("convert: failed to encode YAML: %w", yErr)
		}
		output = strings.TrimRight(string(b), "\n")
	case "toml":
		tbl, ok := val.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("convert: TOML requires a top-level table/object, got %s", jsonTypeName(val))
		}
		sanitized, sErr := sanitizeForTOML(tbl)
		if sErr != nil {
			return nil, sErr
		}
		b, tErr := toml.Marshal(sanitized)
		if tErr != nil {
			return nil, fmt.Errorf("convert: failed to encode TOML: %w", tErr)
		}
		output = strings.TrimRight(string(b), "\n")
	}

	return &ConvertResult{
		FromDetected: detected,
		To:           dstFmt,
		Output:       output,
	}, nil
}

func normalizeFormatName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "yml" {
		return "yaml"
	}
	return n
}

func detectAndParseFormat(trimmed string) (any, string, error) {
	if v, err := parseSingleJSON(trimmed); err == nil {
		return v, "json", nil
	}

	var tomlMap map[string]any
	if err := toml.Unmarshal([]byte(trimmed), &tomlMap); err == nil && len(tomlMap) > 0 {
		return tomlMap, "toml", nil
	}

	if v, err := parseYAMLValue(trimmed); err == nil {
		return v, "yaml", nil
	}

	return nil, "", errors.New("convert: unable to detect or parse input as JSON, TOML, or YAML")
}

func parseYAMLValue(input string) (any, error) {
	dec := yaml.NewDecoder(strings.NewReader(input))
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("multi-document YAML streams are not supported")
		}
		return nil, err
	}
	return val, nil
}

func normalizeValue(val any) any {
	switch v := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			out[k] = normalizeValue(elem)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			out[fmt.Sprint(k)] = normalizeValue(elem)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = normalizeValue(elem)
		}
		return out
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i
		}
		if f, err := v.Float64(); err == nil {
			return f
		}
		return v.String()
	default:
		return val
	}
}

func sanitizeForTOML(val any) (any, error) {
	switch v := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			if elem == nil {
				// TOML has no null type; omit null map entries cleanly or fail?
				// Wait: omitting nil keys vs returning error? Let's check:
				continue
			}
			clean, err := sanitizeForTOML(elem)
			if err != nil {
				return nil, err
			}
			out[k] = clean
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(v))
		for _, elem := range v {
			if elem == nil {
				return nil, errors.New("convert: TOML arrays cannot contain null values")
			}
			clean, err := sanitizeForTOML(elem)
			if err != nil {
				return nil, err
			}
			out = append(out, clean)
		}
		return out, nil
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, nil
		}
		if f, err := v.Float64(); err == nil {
			return f, nil
		}
		return v.String(), nil
	default:
		return v, nil
	}
}
