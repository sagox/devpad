package tools

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// URLParam represents a single decoded query parameter preserving order.
type URLParam struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// URLResult holds the parsed components of a URL.
type URLResult struct {
	Scheme   string     `json:"scheme"`
	Host     string     `json:"host"`
	Port     string     `json:"port"`
	Path     string     `json:"path"`
	Fragment string     `json:"fragment"`
	RawQuery string     `json:"raw_query"`
	Params   []URLParam `json:"params"`
}

// ParseURL parses a URL and preserves the query parameter order from the raw query string.
func ParseURL(input string) (*URLResult, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("empty URL input")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	params := make([]URLParam, 0)
	if u.RawQuery != "" {
		for _, seg := range strings.Split(u.RawQuery, "&") {
			if seg == "" {
				continue
			}
			rawKey, rawVal, hasEq := strings.Cut(seg, "=")
			key, err := url.QueryUnescape(rawKey)
			if err != nil {
				return nil, fmt.Errorf("invalid query key %q: %w", rawKey, err)
			}
			var val string
			if hasEq {
				val, err = url.QueryUnescape(rawVal)
				if err != nil {
					return nil, fmt.Errorf("invalid query value %q: %w", rawVal, err)
				}
			}
			params = append(params, URLParam{Key: key, Value: val})
		}
	}

	return &URLResult{
		Scheme:   u.Scheme,
		Host:     u.Hostname(),
		Port:     u.Port(),
		Path:     u.Path,
		Fragment: u.Fragment,
		RawQuery: u.RawQuery,
		Params:   params,
	}, nil
}

// CIDRResult holds exact IPv4/IPv6 subnet calculations and optional membership testing.
type CIDRResult struct {
	CIDR           string `json:"cidr"`
	IPVersion      int    `json:"ip_version"`
	Network        string `json:"network"`
	Broadcast      string `json:"broadcast,omitempty"`
	Netmask        string `json:"netmask,omitempty"`
	Wildcard       string `json:"wildcard,omitempty"`
	FirstHost      string `json:"first_host"`
	LastHost       string `json:"last_host"`
	TotalAddresses string `json:"total_addresses"`
	UsableHosts    string `json:"usable_hosts"`
	Scope          string `json:"scope"`
	ContainsIP     *bool  `json:"contains_ip,omitempty"`
}

// InspectCIDR inspects an IPv4 or IPv6 CIDR block and optionally checks if containsIP is inside it.
func InspectCIDR(cidrInput, containsIP string) (*CIDRResult, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrInput))
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidrInput, err)
	}

	masked := prefix.Masked()
	addr := masked.Addr()
	bits := masked.Bits()

	res := &CIDRResult{
		CIDR:    masked.String(),
		Network: addr.String(),
		Scope:   classifyIPScope(addr, bits),
	}

	if addr.Is4() {
		res.IPVersion = 4
		raw := addr.As4()
		netU32 := binary.BigEndian.Uint32(raw[:])
		hostBits := uint(32 - bits)
		maskU32 := ^uint32(0) << hostBits
		wildU32 := ^maskU32
		bcastU32 := netU32 | wildU32

		res.Netmask = u32ToAddr(maskU32).String()
		res.Wildcard = u32ToAddr(wildU32).String()
		res.Broadcast = u32ToAddr(bcastU32).String()

		total := new(big.Int).Lsh(big.NewInt(1), hostBits)
		res.TotalAddresses = total.String()

		switch bits {
		case 32:
			res.UsableHosts = "1"
			res.FirstHost = addr.String()
			res.LastHost = addr.String()
		case 31:
			// RFC 3021 point-to-point link: both addresses are usable hosts.
			res.UsableHosts = "2"
			res.FirstHost = addr.String()
			res.LastHost = res.Broadcast
		default:
			usable := new(big.Int).Sub(total, big.NewInt(2))
			res.UsableHosts = usable.String()
			res.FirstHost = u32ToAddr(netU32 + 1).String()
			res.LastHost = u32ToAddr(bcastU32 - 1).String()
		}
	} else {
		res.IPVersion = 6
		raw := addr.As16()
		hostBits := uint(128 - bits)
		total := new(big.Int).Lsh(big.NewInt(1), hostBits)

		netBig := new(big.Int).SetBytes(raw[:])
		lastBig := new(big.Int).Add(netBig, new(big.Int).Sub(total, big.NewInt(1)))
		lastBytes := lastBig.FillBytes(make([]byte, 16))
		var last16 [16]byte
		copy(last16[:], lastBytes)

		res.FirstHost = addr.String()
		res.LastHost = netip.AddrFrom16(last16).String()
		res.TotalAddresses = total.String()
		res.UsableHosts = total.String()
	}

	if checkStr := strings.TrimSpace(containsIP); checkStr != "" {
		ip, err := netip.ParseAddr(checkStr)
		if err != nil {
			return nil, fmt.Errorf("invalid IP address %q: %w", containsIP, err)
		}
		contains := masked.Contains(ip)
		res.ContainsIP = &contains
	}

	return res, nil
}

func u32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func classifyIPScope(addr netip.Addr, prefixBits int) string {
	switch {
	case addr.IsUnspecified() && prefixBits == addr.BitLen():
		return "unspecified"
	case addr.IsLoopback():
		return "loopback"
	case addr.IsMulticast():
		return "multicast"
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return "link-local"
	case addr.IsPrivate():
		return "private"
	default:
		return "global"
	}
}

// TimeResult holds parsed timestamp representations across Unix units, formats, and relative time.
type TimeResult struct {
	Unix         int64  `json:"unix"`
	UnixMS       int64  `json:"unix_ms"`
	UnixUS       int64  `json:"unix_us"`
	UnixNS       int64  `json:"unix_ns"`
	UTC          string `json:"utc"`
	Local        string `json:"local"`
	RFC1123      string `json:"rfc1123"`
	Relative     string `json:"relative"`
	DetectedUnit string `json:"detected_unit"`
}

// ParseTime parses "now", Unix timestamps (auto-detecting s/ms/us/ns), or common date/time layouts.
func ParseTime(input, tz string, now time.Time) (*TimeResult, error) {
	if now.IsZero() {
		now = time.Now()
	}

	loc := time.Local
	parseNaiveLoc := time.UTC
	if tzTrim := strings.TrimSpace(tz); tzTrim != "" {
		loaded, err := time.LoadLocation(tzTrim)
		if err != nil {
			return nil, fmt.Errorf("invalid timezone %q: %w", tz, err)
		}
		loc = loaded
		parseNaiveLoc = loaded
	}

	s := strings.TrimSpace(input)
	var t time.Time
	var unit string

	if s == "" || strings.EqualFold(s, "now") {
		t = now
		unit = "now"
	} else if isSignedDigits(s) {
		val, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unix timestamp out of int64 range: %w", err)
		}
		var uabs uint64
		if val >= 0 {
			uabs = uint64(val)
		} else {
			uabs = uint64(-(val + 1)) + 1
		}
		switch {
		case uabs < 100_000_000_000:
			t = time.Unix(val, 0)
			unit = "seconds"
		case uabs < 100_000_000_000_000:
			t = time.UnixMilli(val)
			unit = "milliseconds"
		case uabs < 100_000_000_000_000_000:
			t = time.UnixMicro(val)
			unit = "microseconds"
		default:
			t = time.Unix(0, val)
			unit = "nanoseconds"
		}
	} else {
		var parsed bool
		type layoutSpec struct {
			layout  string
			unit    string
			hasZone bool
		}
		layouts := []layoutSpec{
			{time.RFC3339Nano, "rfc3339", true},
			{time.RFC1123Z, "rfc1123", true},
			{time.RFC1123, "rfc1123", true},
			{"2006-01-02 15:04:05", "datetime", false},
			{"2006-01-02T15:04:05", "datetime", false},
			{"2006-01-02", "date", false},
		}
		for _, spec := range layouts {
			var candidate time.Time
			var err error
			if spec.hasZone {
				candidate, err = time.Parse(spec.layout, s)
			} else {
				candidate, err = time.ParseInLocation(spec.layout, s, parseNaiveLoc)
			}
			if err == nil {
				t = candidate
				unit = spec.unit
				parsed = true
				break
			}
		}
		if !parsed {
			return nil, fmt.Errorf("unrecognized time format %q", input)
		}
	}

	return &TimeResult{
		Unix:         t.Unix(),
		UnixMS:       t.UnixMilli(),
		UnixUS:       t.UnixMicro(),
		UnixNS:       t.UnixNano(),
		UTC:          t.UTC().Format(time.RFC3339Nano),
		Local:        t.In(loc).Format(time.RFC3339Nano),
		RFC1123:      t.UTC().Format(time.RFC1123),
		Relative:     FormatRelativeDuration(t, now),
		DetectedUnit: unit,
	}, nil
}

func isSignedDigits(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' || s[0] == '+' {
		start = 1
	}
	if start == len(s) {
		return false
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// FormatRelativeDuration formats the delta between target and now as a concise human-readable phrase.
func FormatRelativeDuration(target, now time.Time) string {
	diff := target.Sub(now)
	past := diff < 0
	if past {
		diff = -diff
	}
	if diff < time.Second {
		return "just now"
	}

	days := int64(diff / (24 * time.Hour))
	rem := diff % (24 * time.Hour)
	hours := int64(rem / time.Hour)
	rem %= time.Hour
	mins := int64(rem / time.Minute)
	rem %= time.Minute
	secs := int64(rem / time.Second)

	var core string
	switch {
	case days > 0:
		if hours > 0 {
			core = fmt.Sprintf("%dd %dh", days, hours)
		} else {
			core = fmt.Sprintf("%dd", days)
		}
	case hours > 0:
		if mins > 0 {
			core = fmt.Sprintf("%dh %dm", hours, mins)
		} else {
			core = fmt.Sprintf("%dh", hours)
		}
	case mins > 0:
		if secs > 0 {
			core = fmt.Sprintf("%dm %ds", mins, secs)
		} else {
			core = fmt.Sprintf("%dm", mins)
		}
	default:
		core = fmt.Sprintf("%ds", secs)
	}

	if past {
		return core + " ago"
	}
	return "in " + core
}

// RegexGroup represents a single capture group within a regex match.
type RegexGroup struct {
	Index int    `json:"index"`
	Name  string `json:"name,omitempty"`
	Value string `json:"value"`
}

// RegexMatch represents a single regex match with byte offsets and capture groups.
type RegexMatch struct {
	Full   string       `json:"full"`
	Start  int          `json:"start"`
	End    int          `json:"end"`
	Groups []RegexGroup `json:"groups,omitempty"`
}

// RegexResult contains match results and optional replacement output.
type RegexResult struct {
	Valid      bool         `json:"valid"`
	MatchCount int          `json:"match_count"`
	Matches    []RegexMatch `json:"matches"`
	Replaced   string       `json:"replaced,omitempty"`
}

// RunRegex executes a regular expression against input and optionally applies replacement.
func RunRegex(pattern, input, replace string, replaceMode bool) (*RegexResult, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex pattern: %w", err)
	}

	subexpNames := re.SubexpNames()
	locs := re.FindAllStringSubmatchIndex(input, -1)
	matches := make([]RegexMatch, 0, len(locs))

	for _, loc := range locs {
		m := RegexMatch{
			Full:  input[loc[0]:loc[1]],
			Start: loc[0],
			End:   loc[1],
		}
		if len(loc) > 2 {
			groups := make([]RegexGroup, 0, len(loc)/2-1)
			for g := 1; g < len(loc)/2; g++ {
				gs, ge := loc[2*g], loc[2*g+1]
				val := ""
				if gs >= 0 && ge >= 0 {
					val = input[gs:ge]
				}
				groups = append(groups, RegexGroup{
					Index: g,
					Name:  subexpNames[g],
					Value: val,
				})
			}
			m.Groups = groups
		}
		matches = append(matches, m)
	}

	res := &RegexResult{
		Valid:      true,
		MatchCount: len(matches),
		Matches:    matches,
	}
	if replaceMode {
		res.Replaced = re.ReplaceAllString(input, replace)
	}
	return res, nil
}

// TextStats holds byte, rune, word, and line counts for text.
type TextStats struct {
	Bytes int `json:"bytes"`
	Chars int `json:"chars"`
	Words int `json:"words"`
	Lines int `json:"lines"`
}

// TextResult contains transformed text and its summary statistics.
type TextResult struct {
	Output string    `json:"output"`
	Stats  TextStats `json:"stats"`
}

// TransformText applies a text transformation or computes statistics for input.
func TransformText(input, op string) (*TextResult, error) {
	mode := strings.ToLower(strings.TrimSpace(op))
	var out string

	switch mode {
	case "stats":
		out = input
	case "camel", "snake", "kebab", "pascal", "screaming":
		out = transformCaseMultiline(input, mode)
	case "upper":
		out = strings.ToUpper(input)
	case "lower":
		out = strings.ToLower(input)
	case "sort":
		lines := splitNormalizedLines(input)
		slices.Sort(lines)
		out = strings.Join(lines, "\n")
	case "dedupe":
		lines := splitNormalizedLines(input)
		seen := make(map[string]struct{}, len(lines))
		unique := make([]string, 0, len(lines))
		for _, line := range lines {
			if _, ok := seen[line]; !ok {
				seen[line] = struct{}{}
				unique = append(unique, line)
			}
		}
		out = strings.Join(unique, "\n")
	case "reverse":
		runes := []rune(input)
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		out = string(runes)
	case "trim":
		out = strings.TrimSpace(input)
	case "lines":
		if input == "" {
			out = ""
		} else {
			lines := splitNormalizedLines(input)
			numbered := make([]string, len(lines))
			for i, line := range lines {
				numbered[i] = fmt.Sprintf("%d: %s", i+1, line)
			}
			out = strings.Join(numbered, "\n")
		}
	default:
		return nil, fmt.Errorf("unsupported text operation %q", op)
	}

	return &TextResult{
		Output: out,
		Stats:  computeTextStats(out),
	}, nil
}

func splitNormalizedLines(input string) []string {
	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	if normalized == "" {
		return []string{}
	}
	return strings.Split(normalized, "\n")
}

func computeTextStats(s string) TextStats {
	lines := 0
	if s != "" {
		if strings.HasSuffix(s, "\n") {
			lines = strings.Count(s, "\n")
		} else {
			lines = strings.Count(s, "\n") + 1
		}
	}
	return TextStats{
		Bytes: len(s),
		Chars: utf8.RuneCountInString(s),
		Words: len(strings.Fields(s)),
		Lines: lines,
	}
}

func transformCaseMultiline(input, style string) string {
	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	if !strings.ContainsRune(normalized, '\n') {
		return formatCaseWords(tokenizeIdentifierWords(normalized), style)
	}
	lines := strings.Split(normalized, "\n")
	for i, line := range lines {
		lines[i] = formatCaseWords(tokenizeIdentifierWords(line), style)
	}
	return strings.Join(lines, "\n")
}

func tokenizeIdentifierWords(s string) []string {
	runes := []rune(s)
	words := make([]string, 0)
	var cur []rune

	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}

	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			if unicode.IsLower(prev) || unicode.IsDigit(prev) {
				flush()
			} else if unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

func formatCaseWords(words []string, style string) string {
	if len(words) == 0 {
		return ""
	}
	switch style {
	case "snake":
		lower := make([]string, len(words))
		for i, w := range words {
			lower[i] = strings.ToLower(w)
		}
		return strings.Join(lower, "_")
	case "kebab":
		lower := make([]string, len(words))
		for i, w := range words {
			lower[i] = strings.ToLower(w)
		}
		return strings.Join(lower, "-")
	case "screaming":
		upper := make([]string, len(words))
		for i, w := range words {
			upper[i] = strings.ToUpper(w)
		}
		return strings.Join(upper, "_")
	case "camel":
		var b strings.Builder
		for i, w := range words {
			if i == 0 {
				b.WriteString(strings.ToLower(w))
			} else {
				b.WriteString(capitalizeWord(w))
			}
		}
		return b.String()
	case "pascal":
		var b strings.Builder
		for _, w := range words {
			b.WriteString(capitalizeWord(w))
		}
		return b.String()
	default:
		return strings.Join(words, " ")
	}
}

func capitalizeWord(w string) string {
	if w == "" {
		return ""
	}
	runes := []rune(strings.ToLower(w))
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}

// ChmodResult holds parsed Unix file permissions in octal, symbolic, and descriptive forms.
type ChmodResult struct {
	Octal    string `json:"octal"`
	Symbolic string `json:"symbolic"`
	Owner    string `json:"owner"`
	Group    string `json:"group"`
	Other    string `json:"other"`
	Special  string `json:"special,omitempty"`
}

// ParseChmod parses 3/4-digit octal modes (e.g. 755, 4755) or 9/10-char symbolic modes (e.g. rwxr-xr-x).
func ParseChmod(input string) (*ChmodResult, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, errors.New("empty chmod input")
	}

	var mode uint16
	switch len(s) {
	case 3, 4:
		if !isOctalDigits(s) {
			return nil, fmt.Errorf("invalid octal chmod mode %q", input)
		}
		v, err := strconv.ParseUint(s, 8, 12)
		if err != nil {
			return nil, fmt.Errorf("invalid octal chmod mode %q: %w", input, err)
		}
		mode = uint16(v)
	case 9, 10:
		sym := s
		if len(s) == 10 {
			switch s[0] {
			case '-', 'd', 'l', 'c', 'b', 'p', 's':
				sym = s[1:]
			default:
				return nil, fmt.Errorf("invalid symbolic file type prefix %q in %q", s[0], input)
			}
		}
		parsed, err := parseSymbolicChmod(sym)
		if err != nil {
			return nil, fmt.Errorf("invalid symbolic chmod %q: %w", input, err)
		}
		mode = parsed
	default:
		return nil, fmt.Errorf("invalid chmod input %q: expected 3/4-digit octal or 9/10-char symbolic", input)
	}

	special := (mode >> 9) & 7
	owner := (mode >> 6) & 7
	group := (mode >> 3) & 7
	other := mode & 7

	return &ChmodResult{
		Octal:    fmt.Sprintf("%04o", mode),
		Symbolic: formatSymbolicChmod(special, owner, group, other),
		Owner:    describePermTriad(owner),
		Group:    describePermTriad(group),
		Other:    describePermTriad(other),
		Special:  describeSpecialBits(special),
	}, nil
}

func isOctalDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return true
}

func parseSymbolicChmod(sym string) (uint16, error) {
	if len(sym) != 9 {
		return 0, errors.New("symbolic mode must be 9 characters")
	}
	var special, owner, group, other uint16

	switch sym[0] {
	case 'r':
		owner |= 4
	case '-':
	default:
		return 0, fmt.Errorf("invalid owner read char %q", sym[0])
	}
	switch sym[1] {
	case 'w':
		owner |= 2
	case '-':
	default:
		return 0, fmt.Errorf("invalid owner write char %q", sym[1])
	}
	switch sym[2] {
	case 'x':
		owner |= 1
	case 's':
		owner |= 1
		special |= 4
	case 'S':
		special |= 4
	case '-':
	default:
		return 0, fmt.Errorf("invalid owner exec char %q", sym[2])
	}

	switch sym[3] {
	case 'r':
		group |= 4
	case '-':
	default:
		return 0, fmt.Errorf("invalid group read char %q", sym[3])
	}
	switch sym[4] {
	case 'w':
		group |= 2
	case '-':
	default:
		return 0, fmt.Errorf("invalid group write char %q", sym[4])
	}
	switch sym[5] {
	case 'x':
		group |= 1
	case 's':
		group |= 1
		special |= 2
	case 'S':
		special |= 2
	case '-':
	default:
		return 0, fmt.Errorf("invalid group exec char %q", sym[5])
	}

	switch sym[6] {
	case 'r':
		other |= 4
	case '-':
	default:
		return 0, fmt.Errorf("invalid other read char %q", sym[6])
	}
	switch sym[7] {
	case 'w':
		other |= 2
	case '-':
	default:
		return 0, fmt.Errorf("invalid other write char %q", sym[7])
	}
	switch sym[8] {
	case 'x':
		other |= 1
	case 't':
		other |= 1
		special |= 1
	case 'T':
		special |= 1
	case '-':
	default:
		return 0, fmt.Errorf("invalid other exec char %q", sym[8])
	}

	return (special << 9) | (owner << 6) | (group << 3) | other, nil
}

func formatSymbolicChmod(special, owner, group, other uint16) string {
	var buf [9]byte
	writeTriad := func(dst []byte, perm uint16, specialBit bool, execChar, noExecChar byte) {
		if perm&4 != 0 {
			dst[0] = 'r'
		} else {
			dst[0] = '-'
		}
		if perm&2 != 0 {
			dst[1] = 'w'
		} else {
			dst[1] = '-'
		}
		switch {
		case specialBit && perm&1 != 0:
			dst[2] = execChar
		case specialBit:
			dst[2] = noExecChar
		case perm&1 != 0:
			dst[2] = 'x'
		default:
			dst[2] = '-'
		}
	}

	writeTriad(buf[0:3], owner, special&4 != 0, 's', 'S')
	writeTriad(buf[3:6], group, special&2 != 0, 's', 'S')
	writeTriad(buf[6:9], other, special&1 != 0, 't', 'T')
	return string(buf[:])
}

func describePermTriad(perm uint16) string {
	parts := make([]string, 0, 3)
	if perm&4 != 0 {
		parts = append(parts, "read")
	}
	if perm&2 != 0 {
		parts = append(parts, "write")
	}
	if perm&1 != 0 {
		parts = append(parts, "execute")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func describeSpecialBits(special uint16) string {
	if special == 0 {
		return ""
	}
	parts := make([]string, 0, 3)
	if special&4 != 0 {
		parts = append(parts, "setuid")
	}
	if special&2 != 0 {
		parts = append(parts, "setgid")
	}
	if special&1 != 0 {
		parts = append(parts, "sticky")
	}
	return strings.Join(parts, ", ")
}

// HTTPStatusInfo describes a standard HTTP response status code.
type HTTPStatusInfo struct {
	Code        int    `json:"code"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
}

// HTTPStatusResult holds matching HTTP status definitions.
type HTTPStatusResult struct {
	Matches []HTTPStatusInfo `json:"matches"`
}

var httpStatusTable = []HTTPStatusInfo{
	// 1xx Informational
	{100, "Continue", "1xx Informational", "Interim response indicating the client should continue the request or ignore if already finished."},
	{101, "Switching Protocols", "1xx Informational", "Server is switching protocols as requested by the client Upgrade header."},
	{102, "Processing", "1xx Informational", "Server has received and is processing the request, with no response available yet (WebDAV)."},
	{103, "Early Hints", "1xx Informational", "Returns preliminary Link headers so the user agent can start preloading resources."},

	// 2xx Success
	{200, "OK", "2xx Success", "The request succeeded."},
	{201, "Created", "2xx Success", "The request succeeded and led to the creation of one or more new resources."},
	{202, "Accepted", "2xx Success", "The request has been accepted for processing, but processing has not completed."},
	{203, "Non-Authoritative Information", "2xx Success", "Returned metadata differs from the origin server, typically modified by a transforming proxy."},
	{204, "No Content", "2xx Success", "The request succeeded and there is no additional content to send in the response body."},
	{205, "Reset Content", "2xx Success", "Tells the user agent to reset the document view which caused this request to be sent."},
	{206, "Partial Content", "2xx Success", "Delivers only part of a resource in response to a Range header from the client."},
	{207, "Multi-Status", "2xx Success", "Conveys status information for multiple independent operations (WebDAV)."},
	{208, "Already Reported", "2xx Success", "Avoids repeatedly enumerating internal members of multiple bindings to the same collection (WebDAV)."},
	{226, "IM Used", "2xx Success", "The server fulfilled a GET request using instance-manipulations applied to the current instance."},

	// 3xx Redirection
	{300, "Multiple Choices", "3xx Redirection", "The request has more than one possible response and the user agent should choose one."},
	{301, "Moved Permanently", "3xx Redirection", "The target resource has been assigned a new permanent URI specified in the Location header."},
	{302, "Found", "3xx Redirection", "The target resource resides temporarily under a different URI."},
	{303, "See Other", "3xx Redirection", "Directs the client to retrieve the resource at another URI using a GET request."},
	{304, "Not Modified", "3xx Redirection", "Indicates the cached version of the resource is still valid and need not be retransmitted."},
	{305, "Use Proxy", "3xx Redirection", "Deprecated response indicating the requested resource must be accessed through a proxy."},
	{307, "Temporary Redirect", "3xx Redirection", "Temporarily redirects the client to another URI while preserving the HTTP method and body."},
	{308, "Permanent Redirect", "3xx Redirection", "Permanently redirects the client to another URI while preserving the HTTP method and body."},

	// 4xx Client Error
	{400, "Bad Request", "4xx Client Error", "The server cannot process the request due to malformed syntax or invalid client input."},
	{401, "Unauthorized", "4xx Client Error", "Authentication is required and has failed or has not yet been provided."},
	{402, "Payment Required", "4xx Client Error", "Reserved for future use, occasionally used by APIs for billing or quota enforcement."},
	{403, "Forbidden", "4xx Client Error", "The client does not have permission to access the requested resource."},
	{404, "Not Found", "4xx Client Error", "The server cannot find the requested resource."},
	{405, "Method Not Allowed", "4xx Client Error", "The HTTP request method is known by the server but not supported for the target resource."},
	{406, "Not Acceptable", "4xx Client Error", "No content matches the criteria given in the client's Accept negotiation headers."},
	{407, "Proxy Authentication Required", "4xx Client Error", "Authentication must be performed with a proxy before the request can proceed."},
	{408, "Request Timeout", "4xx Client Error", "The server timed out waiting for the client to send the complete request."},
	{409, "Conflict", "4xx Client Error", "The request conflicts with the current state of the target resource."},
	{410, "Gone", "4xx Client Error", "The target resource has been permanently deleted and will not be available again."},
	{411, "Length Required", "4xx Client Error", "The server requires a valid Content-Length header on the request."},
	{412, "Precondition Failed", "4xx Client Error", "One or more conditions given in the request header fields evaluated to false."},
	{413, "Content Too Large", "4xx Client Error", "The request payload is larger than limits defined by the server."},
	{414, "URI Too Long", "4xx Client Error", "The URI requested by the client is longer than the server is willing to interpret."},
	{415, "Unsupported Media Type", "4xx Client Error", "The media format of the requested payload is not supported by the server."},
	{416, "Range Not Satisfiable", "4xx Client Error", "The range specified by the Range header cannot be fulfilled for the target resource."},
	{417, "Expectation Failed", "4xx Client Error", "The expectation indicated by the Expect request header could not be met by the server."},
	{418, "I'm a teapot", "4xx Client Error", "The server refuses to brew coffee because it is permanently a teapot (RFC 2324 / RFC 9110)."},
	{421, "Misdirected Request", "4xx Client Error", "The request was directed at a server that is unable to produce a response for the scheme and authority."},
	{422, "Unprocessable Content", "4xx Client Error", "The request was well-formed but failed semantic validation."},
	{423, "Locked", "4xx Client Error", "The resource that is being accessed is locked (WebDAV)."},
	{424, "Failed Dependency", "4xx Client Error", "The request failed due to failure of a previous dependent request (WebDAV)."},
	{425, "Too Early", "4xx Client Error", "The server is unwilling to risk processing a request that might be replayed."},
	{426, "Upgrade Required", "4xx Client Error", "The server refuses the current protocol and requires the client to upgrade via the Upgrade header."},
	{428, "Precondition Required", "4xx Client Error", "The origin server requires the request to be conditional to prevent lost-update conflicts."},
	{429, "Too Many Requests", "4xx Client Error", "The user has sent too many requests in a given amount of time (rate limiting)."},
	{431, "Request Header Fields Too Large", "4xx Client Error", "The server is unwilling to process the request because its header fields are too large."},
	{451, "Unavailable For Legal Reasons", "4xx Client Error", "Access to the resource is denied as a consequence of a legal demand."},

	// 5xx Server Error
	{500, "Internal Server Error", "5xx Server Error", "The server encountered an unexpected condition that prevented it from fulfilling the request."},
	{501, "Not Implemented", "5xx Server Error", "The request method is not supported by the server and cannot be handled."},
	{502, "Bad Gateway", "5xx Server Error", "The server acting as a gateway or proxy received an invalid response from an upstream server."},
	{503, "Service Unavailable", "5xx Server Error", "The server is temporarily unable to handle the request due to overload or maintenance."},
	{504, "Gateway Timeout", "5xx Server Error", "The server acting as a gateway or proxy did not receive a timely response from an upstream server."},
	{505, "HTTP Version Not Supported", "5xx Server Error", "The HTTP version used in the request is not supported by the server."},
	{506, "Variant Also Negotiates", "5xx Server Error", "Internal server configuration error where chosen variant resource is configured for transparent negotiation."},
	{507, "Insufficient Storage", "5xx Server Error", "The server is unable to store the representation needed to complete the request (WebDAV)."},
	{508, "Loop Detected", "5xx Server Error", "The server detected an infinite loop while processing the request (WebDAV)."},
	{510, "Not Extended", "5xx Server Error", "Further extensions to the request are required for the server to fulfill it."},
	{511, "Network Authentication Required", "5xx Server Error", "The client needs to authenticate to gain network access, such as behind a captive portal."},
}

// LookupHTTPStatus searches HTTP status codes by numeric prefix or keyword, returning all when query is empty.
func LookupHTTPStatus(query string) *HTTPStatusResult {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		all := make([]HTTPStatusInfo, len(httpStatusTable))
		copy(all, httpStatusTable)
		return &HTTPStatusResult{Matches: all}
	}

	isNumeric := true
	for i := 0; i < len(q); i++ {
		if q[i] < '0' || q[i] > '9' {
			isNumeric = false
			break
		}
	}

	matches := make([]HTTPStatusInfo, 0)
	for _, info := range httpStatusTable {
		codeStr := strconv.Itoa(info.Code)
		if isNumeric {
			if strings.HasPrefix(codeStr, q) {
				matches = append(matches, info)
			}
			continue
		}
		if strings.Contains(codeStr, q) ||
			strings.Contains(strings.ToLower(info.Name), q) ||
			strings.Contains(strings.ToLower(info.Category), q) ||
			strings.Contains(strings.ToLower(info.Description), q) {
			matches = append(matches, info)
		}
	}

	return &HTTPStatusResult{Matches: matches}
}
