package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestTokenRoundTrip(t *testing.T) {
	secret := []byte("18526c3504629cad83b6c247a40e93f9")
	p := TokenPayload{
		Protocol:   "vnc",
		Parameters: map[string]string{"hostname": "1.2.3.4", "port": "5900", "password": "x"},
		Exp:        9999999999,
	}
	tok := signToken(p, secret)
	got, err := verifyToken(tok, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, *got) {
		t.Fatalf("mismatch: %+v vs %+v", p, *got)
	}
	// Tampered token must fail.
	if _, err := verifyToken(tok+"A", secret); err == nil {
		t.Fatal("expected tamper to fail")
	}
}

func TestInstructionRoundTrip(t *testing.T) {
	enc := encodeInstruction("size", "1024", "768", "96")
	if string(enc) != "4.size,4.1024,3.768,2.96;" {
		t.Fatalf("bad encode: %q", enc)
	}
	parts, err := readInstruction(bufio.NewReader(bytes.NewReader(enc)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parts, []string{"size", "1024", "768", "96"}) {
		t.Fatalf("bad decode: %v", parts)
	}
}

func TestConnectSignFlow(t *testing.T) {
	secret := []byte("18526c3504629cad83b6c247a40e93f9")
	emptyFS := fstest.MapFS{"connect.html": &fstest.MapFile{Data: []byte("ok")}}
	h := connectHandler(emptyFS, time.Now(), secret)

	payloadObj := map[string]any{
		"protocol":    "vnc",
		"parameters":  map[string]string{"hostname": "h", "port": "5900"},
		"ttl_seconds": 600,
	}
	payloadBytes, _ := json.Marshal(payloadObj)
	payload := string(payloadBytes)
	ts := time.Now().Unix()
	nonce := "abcd1234"

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(nonce + ":" + strconv.FormatInt(ts, 10) + ":" + payload))
	sig := hex.EncodeToString(mac.Sum(nil))

	body, _ := json.Marshal(map[string]any{
		"ts": ts, "nonce": nonce, "payload": payload, "hmac": sig,
	})
	req := httptest.NewRequest("POST", "/connect", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct{ Token string }
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	tok, err := verifyToken(resp.Token, secret)
	if err != nil {
		t.Fatalf("token verify: %v", err)
	}
	if tok.Protocol != "vnc" || tok.Parameters["hostname"] != "h" {
		t.Fatalf("bad token payload: %+v", tok)
	}

	// Tamper with hmac → 401
	body2, _ := json.Marshal(map[string]any{
		"ts": ts, "nonce": nonce, "payload": payload, "hmac": strings.Repeat("0", 64),
	})
	req2 := httptest.NewRequest("POST", "/connect", bytes.NewReader(body2))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad hmac, got %d", rec2.Code)
	}

	// GET serves the page
	req3 := httptest.NewRequest("GET", "/connect", nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("GET /connect: %d", rec3.Code)
	}
	b, _ := io.ReadAll(rec3.Body)
	if string(b) != "ok" {
		t.Fatalf("unexpected body: %q", b)
	}
}

func TestInstructionUnicode(t *testing.T) {
	// "héllo" — 5 UTF-16 code units; a 4-byte emoji is 2 code units.
	enc := encodeInstruction("clipboard", "héllo🙂")
	parts, err := readInstruction(bufio.NewReader(bytes.NewReader(enc)))
	if err != nil {
		t.Fatal(err)
	}
	if parts[1] != "héllo🙂" {
		t.Fatalf("bad decode: %q", parts[1])
	}
}

// postConnect signs payloadObj with secret the way connect.html does and
// POSTs it to h, returning the recorder.
func postConnect(t *testing.T, h http.Handler, secret []byte, payloadObj map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payloadBytes, _ := json.Marshal(payloadObj)
	payload := string(payloadBytes)
	ts := time.Now().Unix()
	nonce := "abcd1234"
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(nonce + ":" + strconv.FormatInt(ts, 10) + ":" + payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	body, _ := json.Marshal(map[string]any{
		"ts": ts, "nonce": nonce, "payload": payload, "hmac": sig,
	})
	req := httptest.NewRequest("POST", "/connect", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestConnectSignTTL(t *testing.T) {
	secret := []byte("18526c3504629cad83b6c247a40e93f9")
	emptyFS := fstest.MapFS{"connect.html": &fstest.MapFile{Data: []byte("ok")}}
	h := connectHandler(emptyFS, time.Now(), secret)
	base := func(ttl any) map[string]any {
		m := map[string]any{
			"protocol":   "vnc",
			"parameters": map[string]string{"hostname": "h", "port": "5900"},
		}
		if ttl != nil {
			m["ttl_seconds"] = ttl
		}
		return m
	}
	mint := func(payloadObj map[string]any) *TokenPayload {
		rec := postConnect(t, h, secret, payloadObj)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct{ Token string }
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		tok, err := verifyToken(resp.Token, secret)
		if err != nil {
			t.Fatalf("token verify: %v", err)
		}
		return tok
	}

	// ttl_seconds == 0 → no exp → never expires.
	if tok := mint(base(0)); tok.Exp != 0 {
		t.Fatalf("ttl_seconds=0 should mint a token without exp, got exp=%d", tok.Exp)
	}
	// omitted → same as 0.
	if tok := mint(base(nil)); tok.Exp != 0 {
		t.Fatalf("omitted ttl_seconds should mint a token without exp, got exp=%d", tok.Exp)
	}
	// positive → exp ≈ now + ttl.
	now := time.Now().Unix()
	tok := mint(base(600))
	if tok.Exp < now+600-5 || tok.Exp > now+600+5 {
		t.Fatalf("ttl_seconds=600 should give exp≈now+600, got exp=%d (now=%d)", tok.Exp, now)
	}
	// negative → 400.
	if rec := postConnect(t, h, secret, base(-1)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative ttl_seconds, got %d: %s", rec.Code, rec.Body.String())
	}
}
