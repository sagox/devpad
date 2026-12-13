package tools

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRunCodec(t *testing.T) {
	t.Run("base64 roundtrip and tolerance", func(t *testing.T) {
		enc, err := RunCodec("base64", "encode", "Hello, 世界!")
		if err != nil {
			t.Fatalf("encode error: %v", err)
		}
		if enc.Output != "SGVsbG8sIOS4lueVjCE=" {
			t.Fatalf("unexpected base64 output: %q", enc.Output)
		}
		if enc.InputBytes != len("Hello, 世界!") || enc.OutputBytes != len(enc.Output) || !enc.UTF8Valid {
			t.Fatalf("unexpected metadata: %+v", enc)
		}

		// Tolerates missing '=' padding and embedded whitespace/newlines.
		dec, err := RunCodec("base64", "decode", "  SGVs\nbG8s\tIOS4lueVjCE ")
		if err != nil {
			t.Fatalf("decode error: %v", err)
		}
		if dec.Output != "Hello, 世界!" || !dec.UTF8Valid {
			t.Fatalf("unexpected decoded result: %+v", dec)
		}
	})

	t.Run("base64url roundtrip and binary UTF8Valid", func(t *testing.T) {
		raw := string([]byte{0xff, 0xef, 0x00, 0xfe})
		enc, err := RunCodec("base64url", "encode", raw)
		if err != nil {
			t.Fatalf("encode error: %v", err)
		}
		if !strings.ContainsAny(enc.Output, "-_") {
			t.Fatalf("expected URL-safe chars in %q", enc.Output)
		}

		decUnpadded, err := RunCodec("base64url", "decode", enc.Output)
		if err != nil {
			t.Fatalf("unpadded decode failed: %v", err)
		}
		if decUnpadded.Output != raw {
			t.Fatalf("unpadded roundtrip mismatch: got %x want %x", []byte(decUnpadded.Output), []byte(raw))
		}

		dec, err := RunCodec("base64url", "decode", enc.Output+"==")
		if err != nil {
			t.Fatalf("decode with optional padding failed: %v", err)
		}
		if dec.Output != raw {
			t.Fatalf("roundtrip mismatch: got %x want %x", []byte(dec.Output), []byte(raw))
		}
		if dec.UTF8Valid {
			t.Fatalf("expected UTF8Valid=false for non-UTF8 bytes")
		}
		if _, err := RunCodec("base64url", "decode", enc.Output+"="); err == nil {
			t.Fatalf("expected error for malformed 1-char padding on 4-byte payload")
		}
	})

	t.Run("hex encode and flexible decode", func(t *testing.T) {
		enc, err := RunCodec("hex", "encode", "ABC")
		if err != nil {
			t.Fatalf("encode error: %v", err)
		}
		if enc.Output != "414243" {
			t.Fatalf("got %q, want 414243", enc.Output)
		}

		for _, sample := range []string{"de:ad:be:ef", "0xdeadbeef", "0XDE 0xAD\nbe:ef"} {
			dec, err := RunCodec("hex", "decode", sample)
			if err != nil {
				t.Fatalf("decode %q failed: %v", sample, err)
			}
			if dec.OutputBytes != 4 || dec.UTF8Valid {
				t.Fatalf("unexpected hex decode metadata for %q: %+v", sample, dec)
			}
			if got := hex.EncodeToString([]byte(dec.Output)); got != "deadbeef" {
				t.Fatalf("got %q, want deadbeef", got)
			}
		}

		if _, err := RunCodec("hex", "decode", "0x"); err == nil {
			t.Fatalf("expected error for bare 0x")
		}
		if _, err := RunCodec("hex", "decode", "a0xb"); err == nil {
			t.Fatalf("expected error for invalid mid-hex 0x")
		}
	})

	t.Run("url and html codecs", func(t *testing.T) {
		uEnc, err := RunCodec("url", "encode", "a=1&b=hello world")
		if err != nil {
			t.Fatalf("url encode error: %v", err)
		}
		uDec, err := RunCodec("url", "decode", uEnc.Output)
		if err != nil {
			t.Fatalf("url decode error: %v", err)
		}
		if uDec.Output != "a=1&b=hello world" {
			t.Fatalf("got %q", uDec.Output)
		}
		if _, err := RunCodec("url", "decode", "%ZZ"); err == nil {
			t.Fatalf("expected error for malformed percent escape")
		}

		hEnc, err := RunCodec("html", "encode", `<script>alert("x")</script>`)
		if err != nil {
			t.Fatalf("html encode error: %v", err)
		}
		if !strings.Contains(hEnc.Output, "&lt;script&gt;") {
			t.Fatalf("unexpected html encode: %q", hEnc.Output)
		}
		hDec, err := RunCodec("html", "decode", hEnc.Output)
		if err != nil {
			t.Fatalf("html decode error: %v", err)
		}
		if hDec.Output != `<script>alert("x")</script>` {
			t.Fatalf("got %q", hDec.Output)
		}
	})

	t.Run("error paths", func(t *testing.T) {
		if _, err := RunCodec("rot13", "encode", "hi"); err == nil {
			t.Fatalf("expected unsupported codec error")
		}
		if _, err := RunCodec("base64", "hash", "hi"); err == nil {
			t.Fatalf("expected unsupported op error")
		}
		if _, err := RunCodec("base64", "decode", "!!!"); err == nil {
			t.Fatalf("expected invalid base64 error")
		}
	})
}

func TestComputeHashesAndHMACCompare(t *testing.T) {
	// Standard NIST test vector "abc".
	res := ComputeHashes("abc", "", "")
	if res.MD5 != "900150983cd24fb0d6963f7d28e17f72" {
		t.Fatalf("MD5 mismatch: %s", res.MD5)
	}
	if res.SHA1 != "a9993e364706816aba3e25717850c26c9cd0d89d" {
		t.Fatalf("SHA1 mismatch: %s", res.SHA1)
	}
	if res.SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("SHA256 mismatch: %s", res.SHA256)
	}
	if !strings.HasPrefix(res.SHA512, "ddaf35a193617abacc417349ae204131") {
		t.Fatalf("SHA512 mismatch: %s", res.SHA512)
	}
	if res.HMACSHA256 != "" || res.HMACSHA512 != "" {
		t.Fatalf("expected empty HMACs when key is empty")
	}
	if res.CompareMatch != nil {
		t.Fatalf("expected nil CompareMatch when compare is empty")
	}
	if res.InputBytes != 3 {
		t.Fatalf("InputBytes = %d, want 3", res.InputBytes)
	}

	// Verify JSON keeps compare_match as null when nil and omits empty HMACs.
	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	if !strings.Contains(string(rawJSON), `"compare_match":null`) {
		t.Fatalf("expected compare_match:null in %s", rawJSON)
	}

	// Case-insensitive constant-time match against SHA-256.
	matchSHA := ComputeHashes("abc", "", "  BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD ")
	if matchSHA.CompareMatch == nil || !*matchSHA.CompareMatch {
		t.Fatalf("expected CompareMatch=true for uppercase SHA256")
	}

	// HMAC-SHA256 & HMAC-SHA512 with key and comparison against HMAC.
	mac := hmac.New(sha256.New, []byte("secret-key"))
	mac.Write([]byte("payload"))
	expectedHMAC := hex.EncodeToString(mac.Sum(nil))

	withKey := ComputeHashes("payload", "secret-key", strings.ToUpper(expectedHMAC))
	if withKey.HMACSHA256 != expectedHMAC {
		t.Fatalf("HMACSHA256 = %s, want %s", withKey.HMACSHA256, expectedHMAC)
	}
	if len(withKey.HMACSHA512) != 128 {
		t.Fatalf("unexpected HMACSHA512 length: %d", len(withKey.HMACSHA512))
	}
	if withKey.CompareMatch == nil || !*withKey.CompareMatch {
		t.Fatalf("expected CompareMatch=true when comparing against HMACSHA256")
	}

	mismatch := ComputeHashes("payload", "secret-key", strings.Repeat("0", 64))
	if mismatch.CompareMatch == nil || *mismatch.CompareMatch {
		t.Fatalf("expected CompareMatch=false for wrong digest")
	}
}

func TestGenerateAndInspectIDs(t *testing.T) {
	fixedTime := time.Date(2025, 3, 14, 15, 9, 26, 535_000_000, time.UTC)

	t.Run("uuidv4 generation and inspection", func(t *testing.T) {
		res, err := GenerateIDs("uuidv4", 0, fixedTime)
		if err != nil {
			t.Fatalf("GenerateIDs error: %v", err)
		}
		if len(res.IDs) != 1 {
			t.Fatalf("expected default count 1, got %d", len(res.IDs))
		}
		insp, err := InspectID(res.IDs[0])
		if err != nil {
			t.Fatalf("InspectID error: %v", err)
		}
		if insp.Kind != "uuid" || insp.Version != 4 || insp.Variant != "RFC 9562" || len(insp.Hex) != 32 {
			t.Fatalf("unexpected uuidv4 inspect: %+v", insp)
		}
		if insp.Timestamp != "" || insp.UnixMS != 0 {
			t.Fatalf("uuidv4 should not expose timestamp: %+v", insp)
		}
	})

	t.Run("uuidv7 round-trip and monotonicity", func(t *testing.T) {
		res1, err := GenerateIDs("uuidv7", 10, fixedTime)
		if err != nil {
			t.Fatalf("GenerateIDs error: %v", err)
		}
		if len(res1.IDs) != 10 {
			t.Fatalf("expected 10 IDs, got %d", len(res1.IDs))
		}
		seen := make(map[string]bool)
		for _, id := range res1.IDs {
			if seen[id] {
				t.Fatalf("duplicate uuidv7 %s", id)
			}
			seen[id] = true
			insp, err := InspectID(id)
			if err != nil {
				t.Fatalf("InspectID(%s) error: %v", id, err)
			}
			if insp.Kind != "uuid" || insp.Version != 7 || insp.Variant != "RFC 9562" {
				t.Fatalf("unexpected uuidv7 metadata: %+v", insp)
			}
			if insp.UnixMS != fixedTime.UnixMilli() {
				t.Fatalf("UnixMS = %d, want %d", insp.UnixMS, fixedTime.UnixMilli())
			}
			if insp.Timestamp != "2025-03-14T15:09:26.535Z" {
				t.Fatalf("Timestamp = %q, want 2025-03-14T15:09:26.535Z", insp.Timestamp)
			}
		}

		res2, err := GenerateIDs("uuidv7", 1, fixedTime.Add(time.Millisecond))
		if err != nil {
			t.Fatalf("GenerateIDs later error: %v", err)
		}
		if !(res1.IDs[0] < res2.IDs[0]) {
			t.Fatalf("expected uuidv7 ordering: %s < %s", res1.IDs[0], res2.IDs[0])
		}
	})

	t.Run("ulid round-trip and validation", func(t *testing.T) {
		res, err := GenerateIDs("ulid", 5, fixedTime)
		if err != nil {
			t.Fatalf("GenerateIDs error: %v", err)
		}
		for _, id := range res.IDs {
			if len(id) != 26 {
				t.Fatalf("unexpected ULID length: %d", len(id))
			}
			if strings.ContainsAny(id, "ILOUilou") {
				t.Fatalf("ULID %q contains excluded Crockford character", id)
			}
			insp, err := InspectID(strings.ToLower(id))
			if err != nil {
				t.Fatalf("InspectID(%s) error: %v", id, err)
			}
			if insp.Kind != "ulid" || insp.Version != 0 {
				t.Fatalf("unexpected ulid metadata: %+v", insp)
			}
			if insp.UnixMS != fixedTime.UnixMilli() {
				t.Fatalf("UnixMS = %d, want %d", insp.UnixMS, fixedTime.UnixMilli())
			}
			if insp.Timestamp != "2025-03-14T15:09:26.535Z" {
				t.Fatalf("Timestamp = %q", insp.Timestamp)
			}
		}

		// Overflow first char (> 7) and invalid character 'U' must be rejected.
		if _, err := InspectID("80000000000000000000000000"); err == nil {
			t.Fatalf("expected error for 128-bit overflowing ULID")
		}
		if _, err := InspectID("01ARZ3NDEKTSV4RRFFQ69G5FAU"); err == nil {
			t.Fatalf("expected error for invalid character U in ULID")
		}
	})

	t.Run("inspect uuid v1 v3 v5 and alternate encodings", func(t *testing.T) {
		// Construct a UUIDv1 with exact known timestamp: 2020-01-02T03:04:05.600Z
		target := time.Date(2020, 1, 2, 3, 4, 5, 600_000_000, time.UTC)
		const gregorianOffset100ns = int64(122192928000000000)
		ts100ns := uint64(target.Unix()*10_000_000 + int64(target.Nanosecond()/100) + gregorianOffset100ns)
		var b [16]byte
		timeLow := uint32(ts100ns)
		timeMid := uint16(ts100ns >> 32)
		timeHi := uint16(ts100ns>>48) & 0x0fff
		b[0], b[1], b[2], b[3] = byte(timeLow>>24), byte(timeLow>>16), byte(timeLow>>8), byte(timeLow)
		b[4], b[5] = byte(timeMid>>8), byte(timeMid)
		b[6], b[7] = byte(timeHi>>8)|0x10, byte(timeHi)
		b[8] = 0x80 // RFC variant

		insp1, err := InspectID(formatUUID(b))
		if err != nil {
			t.Fatalf("InspectID v1 error: %v", err)
		}
		if insp1.Version != 1 || insp1.Variant != "RFC 9562" || insp1.UnixMS != target.UnixMilli() {
			t.Fatalf("unexpected v1 inspect: %+v (want %d)", insp1, target.UnixMilli())
		}

		// UUIDv3 with URN prefix and UUIDv5 with braces/unhyphenated.
		insp3, err := InspectID("urn:uuid:a3bb189e-8bf9-3888-9912-ace4e6543002")
		if err != nil || insp3.Version != 3 || insp3.Variant != "RFC 9562" {
			t.Fatalf("unexpected v3 inspect: %+v, err=%v", insp3, err)
		}
		insp5, err := InspectID("{886313e1-3b8a-5372-9b90-0c9aee199e5d}")
		if err != nil || insp5.Version != 5 || insp5.Variant != "RFC 9562" {
			t.Fatalf("unexpected v5 inspect: %+v, err=%v", insp5, err)
		}
		inspHex, err := InspectID("886313e13b8a53729b900c9aee199e5d")
		if err != nil || inspHex.Version != 5 {
			t.Fatalf("unexpected unhyphenated inspect: %+v, err=%v", inspHex, err)
		}
	})

	t.Run("generation bounds and errors", func(t *testing.T) {
		if _, err := GenerateIDs("uuidv4", -1, fixedTime); err == nil {
			t.Fatalf("expected error for negative count")
		}
		if _, err := GenerateIDs("uuidv4", 101, fixedTime); err == nil {
			t.Fatalf("expected error for count > 100")
		}
		if res, err := GenerateIDs("uuidv4", 100, fixedTime); err != nil || len(res.IDs) != 100 {
			t.Fatalf("expected count 100 to succeed, got %d, err=%v", len(res.IDs), err)
		}
		if _, err := GenerateIDs("snowflake", 1, fixedTime); err == nil {
			t.Fatalf("expected error for unknown id kind")
		}
		if _, err := InspectID("not-an-id"); err == nil {
			t.Fatalf("expected error for invalid id")
		}
	})
}
