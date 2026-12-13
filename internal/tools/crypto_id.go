package tools

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var crockfordDecodeMap = func() [256]int8 {
	var m [256]int8
	for i := range m {
		m[i] = -1
	}
	for i := 0; i < len(crockfordAlphabet); i++ {
		c := crockfordAlphabet[i]
		m[c] = int8(i)
		if c >= 'A' && c <= 'Z' {
			m[c-'A'+'a'] = int8(i)
		}
	}
	return m
}()

// CodecResult contains the output and byte/UTF-8 metadata of a codec operation.
type CodecResult struct {
	Output      string `json:"output"`
	InputBytes  int    `json:"input_bytes"`
	OutputBytes int    `json:"output_bytes"`
	UTF8Valid   bool   `json:"utf8_valid"`
}

// RunCodec encodes or decodes input using base64, base64url, hex, url, or html.
func RunCodec(codec, op, input string) (*CodecResult, error) {
	c := strings.ToLower(strings.TrimSpace(codec))
	o := strings.ToLower(strings.TrimSpace(op))

	if o != "encode" && o != "decode" {
		return nil, fmt.Errorf("unsupported operation %q: expected encode or decode", op)
	}

	var output string
	switch c {
	case "base64":
		if o == "encode" {
			output = base64.StdEncoding.EncodeToString([]byte(input))
		} else {
			b, err := decodeBase64Flex(input, false)
			if err != nil {
				return nil, fmt.Errorf("base64 decode failed: %w", err)
			}
			output = string(b)
		}
	case "base64url":
		if o == "encode" {
			output = base64.RawURLEncoding.EncodeToString([]byte(input))
		} else {
			b, err := decodeBase64Flex(input, true)
			if err != nil {
				return nil, fmt.Errorf("base64url decode failed: %w", err)
			}
			output = string(b)
		}
	case "hex":
		if o == "encode" {
			output = hex.EncodeToString([]byte(input))
		} else {
			b, err := decodeHexFlex(input)
			if err != nil {
				return nil, fmt.Errorf("hex decode failed: %w", err)
			}
			output = string(b)
		}
	case "url":
		if o == "encode" {
			output = url.QueryEscape(input)
		} else {
			decoded, err := url.QueryUnescape(input)
			if err != nil {
				return nil, fmt.Errorf("url decode failed: %w", err)
			}
			output = decoded
		}
	case "html":
		if o == "encode" {
			output = html.EscapeString(input)
		} else {
			output = html.UnescapeString(input)
		}
	default:
		return nil, fmt.Errorf("unsupported codec %q: expected base64, base64url, hex, url, or html", codec)
	}

	return &CodecResult{
		Output:      output,
		InputBytes:  len(input),
		OutputBytes: len(output),
		UTF8Valid:   utf8.ValidString(output),
	}, nil
}

func decodeBase64Flex(input string, urlSafe bool) ([]byte, error) {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	hasPad := strings.ContainsRune(cleaned, '=')

	if urlSafe {
		if hasPad {
			return base64.URLEncoding.DecodeString(cleaned)
		}
		return base64.RawURLEncoding.DecodeString(cleaned)
	}
	if hasPad {
		return base64.StdEncoding.DecodeString(cleaned)
	}
	return base64.RawStdEncoding.DecodeString(cleaned)
}

func decodeHexFlex(input string) ([]byte, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return []byte{}, nil
	}

	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || r == ':'
	})
	var b strings.Builder
	b.Grow(len(trimmed))
	sawPrefix := false
	for _, p := range parts {
		if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
			p = p[2:]
			sawPrefix = true
		}
		b.WriteString(p)
	}
	cleaned := b.String()
	if cleaned == "" && sawPrefix {
		return nil, errors.New("empty hex payload after 0x prefix")
	}
	return hex.DecodeString(cleaned)
}

// HashResult holds computed digests, optional HMACs, and optional comparison status.
type HashResult struct {
	MD5          string `json:"md5"`
	SHA1         string `json:"sha1"`
	SHA256       string `json:"sha256"`
	SHA512       string `json:"sha512"`
	HMACSHA256   string `json:"hmac_sha256,omitempty"`
	HMACSHA512   string `json:"hmac_sha512,omitempty"`
	CompareMatch *bool  `json:"compare_match"`
	InputBytes   int    `json:"input_bytes"`
}

// ComputeHashes computes MD5, SHA-1, SHA-256, SHA-512, optional HMACs, and constant-time digest comparison.
func ComputeHashes(input, key, compare string) *HashResult {
	data := []byte(input)

	md5Sum := md5.Sum(data)
	sha1Sum := sha1.Sum(data)
	sha256Sum := sha256.Sum256(data)
	sha512Sum := sha512.Sum512(data)

	res := &HashResult{
		MD5:        hex.EncodeToString(md5Sum[:]),
		SHA1:       hex.EncodeToString(sha1Sum[:]),
		SHA256:     hex.EncodeToString(sha256Sum[:]),
		SHA512:     hex.EncodeToString(sha512Sum[:]),
		InputBytes: len(data),
	}

	if key != "" {
		keyBytes := []byte(key)

		mac256 := hmac.New(sha256.New, keyBytes)
		mac256.Write(data)
		res.HMACSHA256 = hex.EncodeToString(mac256.Sum(nil))

		mac512 := hmac.New(sha512.New, keyBytes)
		mac512.Write(data)
		res.HMACSHA512 = hex.EncodeToString(mac512.Sum(nil))
	}

	if compare != "" {
		target := []byte(strings.ToLower(strings.TrimSpace(compare)))
		candidates := []string{res.MD5, res.SHA1, res.SHA256, res.SHA512}
		if key != "" {
			candidates = append(candidates, res.HMACSHA256, res.HMACSHA512)
		}
		matched := 0
		for _, digest := range candidates {
			if subtle.ConstantTimeCompare(target, []byte(digest)) == 1 {
				matched = 1
			}
		}
		m := matched == 1
		res.CompareMatch = &m
	}

	return res
}

// IDInspect represents decoded metadata from a UUID or ULID.
type IDInspect struct {
	Kind      string `json:"kind"`
	Version   int    `json:"version,omitempty"`
	Variant   string `json:"variant,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
	UnixMS    int64  `json:"unix_ms,omitempty"`
	Hex       string `json:"hex"`
}

// IDResult contains generated IDs or an inspected ID breakdown.
type IDResult struct {
	IDs       []string   `json:"ids,omitempty"`
	Inspected *IDInspect `json:"inspected,omitempty"`
}

// GenerateIDs generates count (default 1, max 100) IDs of kind uuidv4, uuidv7, or ulid.
func GenerateIDs(kind string, count int, now time.Time) (*IDResult, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if count == 0 {
		count = 1
	}
	if count < 0 || count > 100 {
		return nil, fmt.Errorf("count must be between 1 and 100, got %d", count)
	}
	if now.IsZero() {
		now = time.Now()
	}

	ids := make([]string, 0, count)
	switch k {
	case "uuidv4":
		for i := 0; i < count; i++ {
			id, err := generateUUIDv4()
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
	case "uuidv7":
		for i := 0; i < count; i++ {
			id, err := generateUUIDv7(now)
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
	case "ulid":
		for i := 0; i < count; i++ {
			id, err := generateULID(now)
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
	default:
		return nil, fmt.Errorf("unsupported id kind %q: expected uuidv4, uuidv7, or ulid", kind)
	}

	return &IDResult{IDs: ids}, nil
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("random read failed: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return formatUUID(b), nil
}

func generateUUIDv7(now time.Time) (string, error) {
	ms := now.UnixMilli()
	if ms < 0 {
		return "", fmt.Errorf("uuidv7 timestamp must be non-negative, got %d ms", ms)
	}
	var b [16]byte
	ums := uint64(ms)
	b[0] = byte(ums >> 40)
	b[1] = byte(ums >> 32)
	b[2] = byte(ums >> 24)
	b[3] = byte(ums >> 16)
	b[4] = byte(ums >> 8)
	b[5] = byte(ums)
	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("random read failed: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return formatUUID(b), nil
}

func formatUUID(b [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

func generateULID(now time.Time) (string, error) {
	ms := now.UnixMilli()
	if ms < 0 || ms > (1<<48)-1 {
		return "", fmt.Errorf("ulid timestamp out of 48-bit range: %d ms", ms)
	}
	var b [16]byte
	ums := uint64(ms)
	b[0] = byte(ums >> 40)
	b[1] = byte(ums >> 32)
	b[2] = byte(ums >> 24)
	b[3] = byte(ums >> 16)
	b[4] = byte(ums >> 8)
	b[5] = byte(ums)
	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("random read failed: %w", err)
	}
	return encodeULID(b), nil
}

func encodeULID(b [16]byte) string {
	var out [26]byte
	// 48-bit timestamp -> 10 Crockford Base32 chars
	out[0] = crockfordAlphabet[(b[0]&224)>>5]
	out[1] = crockfordAlphabet[b[0]&31]
	out[2] = crockfordAlphabet[(b[1]&248)>>3]
	out[3] = crockfordAlphabet[((b[1]&7)<<2)|((b[2]&192)>>6)]
	out[4] = crockfordAlphabet[(b[2]&62)>>1]
	out[5] = crockfordAlphabet[((b[2]&1)<<4)|((b[3]&240)>>4)]
	out[6] = crockfordAlphabet[((b[3]&15)<<1)|((b[4]&128)>>7)]
	out[7] = crockfordAlphabet[(b[4]&124)>>2]
	out[8] = crockfordAlphabet[((b[4]&3)<<3)|((b[5]&224)>>5)]
	out[9] = crockfordAlphabet[b[5]&31]

	// 80-bit randomness -> 16 Crockford Base32 chars (two 40-bit blocks)
	encodeULID40Bits(b[6:11], out[10:18])
	encodeULID40Bits(b[11:16], out[18:26])
	return string(out[:])
}

func encodeULID40Bits(src, dst []byte) {
	dst[0] = crockfordAlphabet[src[0]>>3]
	dst[1] = crockfordAlphabet[((src[0]&0x07)<<2)|(src[1]>>6)]
	dst[2] = crockfordAlphabet[(src[1]>>1)&0x1f]
	dst[3] = crockfordAlphabet[((src[1]&0x01)<<4)|(src[2]>>4)]
	dst[4] = crockfordAlphabet[((src[2]&0x0f)<<1)|(src[3]>>7)]
	dst[5] = crockfordAlphabet[(src[3]>>2)&0x1f]
	dst[6] = crockfordAlphabet[((src[3]&0x03)<<3)|(src[4]>>5)]
	dst[7] = crockfordAlphabet[src[4]&0x1f]
}

// InspectID parses a UUID (v1, v3, v4, v5, v7) or 26-char Crockford Base32 ULID.
func InspectID(input string) (*IDInspect, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, errors.New("empty ID input")
	}

	if len(s) == 26 {
		if b, unixMS, ok := decodeULID(s); ok {
			t := time.UnixMilli(unixMS).UTC()
			return &IDInspect{
				Kind:      "ulid",
				Timestamp: t.Format(time.RFC3339Nano),
				UnixMS:    unixMS,
				Hex:       hex.EncodeToString(b[:]),
			}, nil
		}
	}

	b, err := parseUUIDBytes(s)
	if err != nil {
		return nil, fmt.Errorf("invalid UUID or ULID %q", input)
	}

	ver := int(b[6] >> 4)
	variant := uuidVariantName(b[8])
	res := &IDInspect{
		Kind:    "uuid",
		Version: ver,
		Variant: variant,
		Hex:     hex.EncodeToString(b[:]),
	}

	if (b[8] & 0xc0) == 0x80 {
		switch ver {
		case 7:
			unixMS := int64(uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5]))
			t := time.UnixMilli(unixMS).UTC()
			res.UnixMS = unixMS
			res.Timestamp = t.Format(time.RFC3339Nano)
		case 1:
			t := uuidV1Timestamp(b)
			res.UnixMS = t.UnixMilli()
			res.Timestamp = t.Format(time.RFC3339Nano)
		}
	}

	return res, nil
}

func parseUUIDBytes(s string) ([16]byte, error) {
	var zero [16]byte
	if len(s) >= 9 && strings.EqualFold(s[:9], "urn:uuid:") {
		s = s[9:]
	}
	if len(s) >= 2 && s[0] == '{' && s[len(s)-1] == '}' {
		s = s[1 : len(s)-1]
	}

	var hexStr string
	switch len(s) {
	case 36:
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return zero, errors.New("malformed UUID hyphens")
		}
		hexStr = s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	case 32:
		hexStr = s
	default:
		return zero, errors.New("unexpected UUID length")
	}

	decoded, err := hex.DecodeString(hexStr)
	if err != nil || len(decoded) != 16 {
		return zero, errors.New("invalid UUID hex")
	}
	var b [16]byte
	copy(b[:], decoded)
	return b, nil
}

func uuidVariantName(b byte) string {
	switch {
	case b&0x80 == 0x00:
		return "NCS"
	case b&0xc0 == 0x80:
		return "RFC 9562"
	case b&0xe0 == 0xc0:
		return "Microsoft"
	default:
		return "Future"
	}
}

func uuidV1Timestamp(b [16]byte) time.Time {
	// 100-nanosecond intervals between 1582-10-15T00:00:00Z and 1970-01-01T00:00:00Z.
	const gregorianToUnix100ns = int64(122192928000000000)

	timeLow := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	timeMid := uint64(b[4])<<8 | uint64(b[5])
	timeHi := uint64(b[6]&0x0f)<<8 | uint64(b[7])
	ts100ns := (timeHi << 48) | (timeMid << 32) | timeLow

	unix100ns := int64(ts100ns) - gregorianToUnix100ns
	sec := unix100ns / 10_000_000
	rem := unix100ns % 10_000_000
	if rem < 0 {
		sec--
		rem += 10_000_000
	}
	return time.Unix(sec, rem*100).UTC()
}

func decodeULID(s string) ([16]byte, int64, bool) {
	var b [16]byte
	if len(s) != 26 {
		return b, 0, false
	}
	var v [26]byte
	for i := 0; i < 26; i++ {
		d := crockfordDecodeMap[s[i]]
		if d < 0 {
			return b, 0, false
		}
		v[i] = byte(d)
	}
	// First character carries 3 bits of the 48-bit timestamp; values > 7 overflow 128 bits.
	if v[0] > 7 {
		return b, 0, false
	}

	b[0] = (v[0] << 5) | v[1]
	b[1] = (v[2] << 3) | (v[3] >> 2)
	b[2] = (v[3] << 6) | (v[4] << 1) | (v[5] >> 4)
	b[3] = (v[5] << 4) | (v[6] >> 1)
	b[4] = (v[6] << 7) | (v[7] << 2) | (v[8] >> 3)
	b[5] = (v[8] << 5) | v[9]

	b[6] = (v[10] << 3) | (v[11] >> 2)
	b[7] = (v[11] << 6) | (v[12] << 1) | (v[13] >> 4)
	b[8] = (v[13] << 4) | (v[14] >> 1)
	b[9] = (v[14] << 7) | (v[15] << 2) | (v[16] >> 3)
	b[10] = (v[16] << 5) | v[17]

	b[11] = (v[18] << 3) | (v[19] >> 2)
	b[12] = (v[19] << 6) | (v[20] << 1) | (v[21] >> 4)
	b[13] = (v[21] << 4) | (v[22] >> 1)
	b[14] = (v[22] << 7) | (v[23] << 2) | (v[24] >> 3)
	b[15] = (v[24] << 5) | v[25]

	unixMS := int64(uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5]))
	return b, unixMS, true
}
