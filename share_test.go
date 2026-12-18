package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"
)

// Tab IDs, as pages keep them.
const (
	tabA = "tab-aaaaaaaaaaaaaaaa"
	tabB = "tab-bbbbbbbbbbbbbbbb"
	tabC = "tab-cccccccccccccccc"
	tabD = "tab-dddddddddddddddd"
)

// Where fakeArgs puts read-only and color-scheme in `connect`.
const (
	argReadOnly    = 3
	argColorScheme = 4
)

// shareServer starts guacweb on a fake guacd, with shared sessions that
// outlive their last person by grace.
func shareServer(t *testing.T, grace time.Duration, recs *recordingStore) (*httptest.Server, *fakeGuacd) {
	t.Helper()
	g := newFakeGuacd(t)
	return shareServerOn(t, grace, recs, g.ln.Addr().String()), g
}

func shareServerOn(t *testing.T, grace time.Duration, recs *recordingStore, guacdAddr string) *httptest.Server {
	t.Helper()
	oldGrace, oldEnd := shareGrace, shareEndWait
	shareGrace, shareEndWait = grace, 50*time.Millisecond
	defer func() { shareGrace, shareEndWait = oldGrace, oldEnd }()
	if recs == nil {
		recs = testRecordings(t, nil)
	}
	return httptestServer(t, newMux(fstest.MapFS{}, time.Now(), []byte(testSecret), guacdAddr, recs))
}

// shareToken signs an SSH token to one target, alice@10.0.0.9.
func shareToken(share string, kv ...string) string {
	p := map[string]string{"hostname": "10.0.0.9", "port": "22", "username": "alice", "password": "pw"}
	for i := 0; i+1 < len(kv); i += 2 {
		p[kv[i]] = kv[i+1]
	}
	return signToken(TokenPayload{Protocol: "ssh", Parameters: p, Share: share,
		Meta: metaMap{{"name", "n-" + share}}}, []byte(testSecret))
}

// tpage is a test's session page: a tunnel's WebSocket, read in the
// background.
type tpage struct {
	t      *testing.T
	ws     *websocket.Conn
	wmu    sync.Mutex
	insts  chan []string
	closed chan struct{}
}

func dialPage(t *testing.T, srv *httptest.Server, path string, h http.Header) *tpage {
	t.Helper()
	ws, res, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+path, h)
	if err != nil {
		code := 0
		if res != nil {
			code = res.StatusCode
		}
		t.Fatalf("dial %s: %v (%d)", path, err, code)
	}
	p := &tpage{t: t, ws: ws, insts: make(chan []string, 4096), closed: make(chan struct{})}
	go func() {
		defer close(p.closed)
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			insts, err := parseFrame(data)
			if err != nil {
				p.insts <- []string{"!malformed", string(data)}
				return
			}
			for _, inst := range insts {
				p.insts <- inst
			}
		}
	}()
	t.Cleanup(func() { ws.Close() })
	return p
}

// openPage opens a tunnel the way the session page does. width tells its
// guacd user apart from the others.
func openPage(t *testing.T, srv *httptest.Server, tok, tab string, width int) *tpage {
	t.Helper()
	q := url.Values{"token": {tok}, "width": {strconv.Itoa(width)}, "height": {"700"}}
	if tab != "" {
		q.Set("tab", tab)
	}
	return dialPage(t, srv, "/websocket-tunnel?"+q.Encode(), nil)
}

func (p *tpage) frame(insts ...[]string) {
	p.t.Helper()
	var b []byte
	for _, inst := range insts {
		b = append(b, encodeInstruction(inst...)...)
	}
	p.raw(b)
}

func (p *tpage) raw(b []byte) {
	p.t.Helper()
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := p.ws.WriteMessage(websocket.TextMessage, b); err != nil {
		p.t.Fatalf("send: %v", err)
	}
}

func (p *tpage) send(parts ...string) {
	p.t.Helper()
	p.frame(parts)
}

func (p *tpage) close() { p.ws.Close() }

// next returns the next instruction guacweb sent, or nil once the tunnel
// closed and everything sent before was read.
func (p *tpage) next() []string {
	p.t.Helper()
	var inst []string
	select {
	case inst = <-p.insts:
	case <-p.closed:
		select {
		case inst = <-p.insts:
		default:
			return nil
		}
	case <-time.After(5 * time.Second):
		p.t.Fatal("page got nothing for 5s")
	}
	if inst[0] == "!malformed" {
		p.t.Fatalf("malformed frame from guacweb: %q", inst[1])
	}
	return inst
}

// until returns what the page got up to and including the first
// instruction with opcode op whose arguments start with args.
func (p *tpage) until(op string, args ...string) [][]string {
	p.t.Helper()
	var got [][]string
	for {
		inst := p.next()
		if inst == nil {
			p.t.Fatalf("tunnel closed before %s %v, after %v", op, args, got)
		}
		got = append(got, inst)
		if inst[0] == op && len(inst)-1 >= len(args) && reflect.DeepEqual(inst[1:1+len(args)], args) {
			return got
		}
	}
}

// state waits for a state message that pred accepts (any, if nil).
func (p *tpage) state(pred func(shareState) bool) shareState {
	p.t.Helper()
	for {
		inst := p.next()
		if inst == nil {
			p.t.Fatal("tunnel closed while waiting for a state")
		}
		if inst[0] != shareOpcode {
			continue
		}
		if len(inst) != 3 || inst[1] != "state" {
			p.t.Fatalf("bad share message %q", inst)
		}
		var st shareState
		if err := json.Unmarshal([]byte(inst[2]), &st); err != nil {
			p.t.Fatalf("bad state %q: %v", inst[2], err)
		}
		if pred == nil || pred(st) {
			return st
		}
	}
}

// ended waits for guacweb to close the tunnel, and returns the last error
// it sent, if any.
func (p *tpage) ended() []string {
	p.t.Helper()
	var last []string
	deadline := time.After(10 * time.Second)
	for {
		select {
		case inst := <-p.insts:
			if inst[0] == "error" {
				last = inst
			}
		case <-p.closed:
			for {
				select {
				case inst := <-p.insts:
					if inst[0] == "error" {
						last = inst
					}
				default:
					return last
				}
			}
		case <-deadline:
			p.t.Fatal("tunnel still open after 10s")
		}
	}
}

// wantError checks that the page was told why with code, in words
// containing msg.
func wantError(t *testing.T, e []string, code int, msg string) {
	t.Helper()
	if len(e) != 3 || e[2] != strconv.Itoa(code) || !strings.Contains(e[1], msg) {
		t.Fatalf("error = %q, want code %#x with %q", e, code, msg)
	}
}

func opcodes(insts [][]string) []string {
	var out []string
	for _, inst := range insts {
		out = append(out, inst[0])
	}
	return out
}

func hasInst(insts [][]string, want ...string) bool {
	for _, inst := range insts {
		if reflect.DeepEqual(inst, want) {
			return true
		}
	}
	return false
}

func isOwner(c *fakeConn) bool { return !strings.HasPrefix(c.selected, "$") }

// joined finds the guacd user of the page opened with width.
func joined(t *testing.T, g *fakeGuacd, width int) *fakeConn {
	t.Helper()
	w := strconv.Itoa(width)
	return g.find(t, "a join from width "+w, func(c *fakeConn) bool {
		return !isOwner(c) && c.width == w
	})
}

func owner(t *testing.T, g *fakeGuacd) *fakeConn {
	t.Helper()
	return g.find(t, "an owner", isOwner)
}

// tadmin is a signed-in admin.
type tadmin struct {
	t      *testing.T
	srv    *httptest.Server
	cookie *http.Cookie
	csrf   string
}

func newAdmin(t *testing.T, srv *httptest.Server) *tadmin {
	t.Helper()
	res, _ := adminLogin(t, srv, mintAdminLogin([]byte(testSecret), time.Now().Add(10*time.Second)))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("admin login = %d", res.StatusCode)
	}
	a := &tadmin{t: t, srv: srv, cookie: res.Cookies()[0]}
	a.sessions()
	return a
}

// sessions lists the open sessions, decoded and raw.
func (a *tadmin) sessions() ([]liveSession, string) {
	a.t.Helper()
	req, _ := http.NewRequest("GET", a.srv.URL+"/admin/sessions", nil)
	req.AddCookie(a.cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var body struct {
		Sessions []liveSession
		CSRF     string
	}
	if err := json.Unmarshal(raw, &body); err != nil || res.StatusCode != http.StatusOK {
		a.t.Fatalf("sessions = %d %s", res.StatusCode, raw)
	}
	a.csrf = body.CSRF
	return body.Sessions, string(raw)
}

// waitSessions waits for the session list to satisfy pred.
func (a *tadmin) waitSessions(what string, pred func([]liveSession) bool) []liveSession {
	a.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s, raw := a.sessions()
		if pred(s) {
			return s
		}
		if time.Now().After(deadline) {
			a.t.Fatalf("sessions never %s: %s", what, raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// view opens an admin tunnel to session id; with control, in control.
func (a *tadmin) view(id string, control bool) *tpage {
	a.t.Helper()
	q := url.Values{"csrf": {a.csrf}, "id": {id}, "width": {"1280"}, "height": {"800"}}
	if control {
		q.Set("control", "1")
	}
	h := http.Header{}
	h.Set("Cookie", a.cookie.Name+"="+a.cookie.Value)
	return dialPage(a.t, a.srv, "/admin/websocket-tunnel?"+q.Encode(), h)
}

// check asks POST /api/check about tok, from tab.
func check(t *testing.T, srv *httptest.Server, tok, tab string) checkResult {
	t.Helper()
	code, res, raw := checkRaw(t, srv, map[string]string{"token": tok, "tab": tab})
	if code != http.StatusOK {
		t.Fatalf("check = %d %s", code, raw)
	}
	return res
}

// waitCheck asks POST /api/check until pred accepts the answer.
func waitCheck(t *testing.T, srv *httptest.Server, tok, tab string, pred func(checkResult) bool) checkResult {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := check(t, srv, tok, tab)
		if pred(c) {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("check never came: last %+v", c)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func checkRaw(t *testing.T, srv *httptest.Server, body any) (int, checkResult, string) {
	t.Helper()
	b, ok := body.([]byte)
	if !ok {
		b, _ = json.Marshal(body)
	}
	res, err := http.Post(srv.URL+"/api/check", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var out checkResult
	json.Unmarshal(raw, &out)
	return res.StatusCode, out, string(raw)
}

func TestShareTokens(t *testing.T) {
	secret := []byte(testSecret)
	for _, s := range []string{"", shareSeparate, shareSingle, shareMulti, shareExclusive} {
		p, err := verifyToken(signToken(TokenPayload{Protocol: "ssh", Share: s}, secret), secret)
		if err != nil || p.Share != s {
			t.Errorf("share %q: %+v, %v", s, p, err)
		}
	}
	// A mode guacweb does not know could promise what it does not keep.
	for _, s := range []string{"Exclusive", "single", " exclusive", "none", "exclusive\x00"} {
		_, err := verifyToken(signToken(TokenPayload{Protocol: "ssh", Share: s}, secret), secret)
		if err == nil || !strings.Contains(err.Error(), "unknown share") {
			t.Errorf("share %q: %v, want unknown share", s, err)
		}
	}
	if m := shareMode(&TokenPayload{}); m != shareSeparate {
		t.Errorf("no share = %q", m)
	}

	h := connectHandler(fstest.MapFS{}, time.Now(), secret)
	rec := postConnect(t, h, secret, map[string]any{"protocol": "ssh",
		"parameters": map[string]string{"hostname": "h"}, "share": "exclusive"})
	var resp struct{ Token string }
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if p, err := verifyToken(resp.Token, secret); err != nil || p.Share != shareExclusive {
		t.Fatalf("/connect share: %d %s: %+v %v", rec.Code, rec.Body, p, err)
	}
	rec = postConnect(t, h, secret, map[string]any{"protocol": "ssh", "share": "bogus"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("/connect bad share = %d", rec.Code)
	}

	for v, want := range map[string]time.Duration{"": defaultShareGrace, "0": 0, "0s": 0, "30s": 30 * time.Second, "2m": 2 * time.Minute} {
		if d, err := parseShareGrace(v); err != nil || d != want {
			t.Errorf("grace %q = %v, %v; want %v", v, d, err, want)
		}
	}
	for _, v := range []string{"-1s", "10", "soon"} {
		if _, err := parseShareGrace(v); err == nil {
			t.Errorf("grace %q accepted", v)
		}
	}
}

func TestTargetKey(t *testing.T) {
	key := func(proto string, kv ...string) string {
		p := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			p[kv[i]] = kv[i+1]
		}
		return targetKey(&TokenPayload{Protocol: proto, Parameters: p})
	}
	same := [][2]string{
		{key("ssh", "hostname", "Host.Example", "username", "u"), key("SSH", "hostname", " host.example ", "port", "22", "username", "u")},
		{key("ssh", "hostname", "h", "port", "022", "username", "u"), key("ssh", "hostname", "h", "username", "u")},
		{key("telnet", "hostname", "h"), key("telnet", "hostname", "h", "port", "23")},
		{key("rdp", "hostname", "h", "username", "u", "domain", "CORP"), key("rdp", "hostname", "h", "port", "3389", "username", "u", "domain", "corp")},
		{key("rdp", "hostname", "h", "security", "vmconnect", "preconnection-blob", "vm1"),
			key("rdp", "hostname", "h", "port", "2179", "security", "VMConnect", "preconnection-blob", "vm1")},
		{key("vnc", "hostname", "h", "password", "a"), key("vnc", "hostname", "h", "port", "5900", "password", "b")},
		{key("kubernetes", "hostname", "k", "pod", "p"), key("kubernetes", "hostname", "k", "port", "8080", "namespace", "default", "pod", "p")},
		// What does not name the target does not matter.
		{key("ssh", "hostname", "h", "username", "u", "password", "a", "read-only", "true", "color-scheme", "x"),
			key("ssh", "hostname", "h", "username", "u", "private-key", "k")},
	}
	for i, c := range same {
		if c[0] != c[1] {
			t.Errorf("same %d: %q != %q", i, c[0], c[1])
		}
	}
	differ := [][2]string{
		{key("ssh", "hostname", "h", "username", "u"), key("ssh", "hostname", "h", "username", "U")},
		{key("ssh", "hostname", "h", "username", "u"), key("ssh", "hostname", "h2", "username", "u")},
		{key("ssh", "hostname", "h", "username", "u"), key("telnet", "hostname", "h", "port", "22", "username", "u")},
		{key("ssh", "hostname", "h", "username", "u"), key("ssh", "hostname", "h", "port", "2222", "username", "u")},
		{key("rdp", "hostname", "h", "username", "u"), key("rdp", "hostname", "h", "username", "u", "domain", "corp")},
		{key("rdp", "hostname", "h", "security", "vmconnect", "preconnection-blob", "vm1"),
			key("rdp", "hostname", "h", "security", "vmconnect", "preconnection-blob", "vm2")},
		{key("rdp", "hostname", "h"), key("rdp", "hostname", "h", "security", "vmconnect")},
		{key("vnc", "hostname", "repeater", "dest-host", "a"), key("vnc", "hostname", "repeater", "dest-host", "b")},
		{key("kubernetes", "hostname", "k", "pod", "p"), key("kubernetes", "hostname", "k", "pod", "p", "container", "c")},
		{key("kubernetes", "hostname", "k", "pod", "p"), key("kubernetes", "hostname", "k", "namespace", "n", "pod", "p")},
		// No value can pass for two.
		{key("ssh", "hostname", "h\x0022\x00u", "port", "1"), key("ssh", "hostname", "h", "username", "u\x0022\x001")},
		{key("ssh", "hostname", `h","22","u`), key("ssh", "hostname", "h", "username", "u")},
	}
	for i, c := range differ {
		if c[0] == c[1] {
			t.Errorf("differ %d: both %q", i, c[0])
		}
	}
}

func TestValidTab(t *testing.T) {
	for s, ok := range map[string]bool{
		"":                       false,
		strings.Repeat("a", 15):  false,
		strings.Repeat("a", 16):  true,
		strings.Repeat("Z9", 32): true,
		strings.Repeat("a", 65):  false,
		"abcdefgh-_ABC12345":     true,
		"abcdefgh ijklmnopq":     false,
		"abcdefgh/ijklmnopq":     false,
		"abcdefghijklmnöpq":      false,
	} {
		if got := validTab(s) != ""; got != ok {
			t.Errorf("validTab(%q) = %v", s, got)
		}
	}
}

func TestHeldInput(t *testing.T) {
	var h heldInput
	for _, inst := range [][]string{
		{"key", "65507", "1"}, {"key", "97", "1"}, {"key", "97", "0"}, {"key", "65505", "1"},
		{"mouse", "10", "20", "1"},
	} {
		h.note(inst)
	}
	want := string(encodeInstruction("key", "65505", "0")) + string(encodeInstruction("key", "65507", "0")) +
		string(encodeInstruction("mouse", "10", "20", "0"))
	if got := string(h.releases()); got != want {
		t.Fatalf("releases = %q, want %q", got, want)
	}
	if got := h.releases(); len(got) != 0 {
		t.Fatalf("second releases = %q", got)
	}
	h.note([]string{"mouse", "5", "6", "0"})
	h.note([]string{"mouse", "5", "6"})
	if got := h.releases(); len(got) != 0 {
		t.Fatalf("no button down, releases = %q", got)
	}
	h.open("3", false)
	if !h.isOpen("3") || h.isOpen("4") {
		t.Fatal("open streams")
	}
	h.note([]string{"end", "3"})
	if h.isOpen("3") {
		t.Fatal("ended stream still open")
	}
}

func TestPointerEcho(t *testing.T) {
	var none *pointerEcho
	none.note("1", "2")
	if none.matches("1", "2") {
		t.Fatal("nil echo matched")
	}
	e := &pointerEcho{window: 50 * time.Millisecond}
	if e.matches("1", "2") {
		t.Fatal("empty echo matched")
	}
	e.note("1", "2")
	if !e.matches("1", "2") || e.matches("2", "1") || e.matches("1", "") {
		t.Fatal("echo match")
	}
	time.Sleep(80 * time.Millisecond)
	if e.matches("1", "2") {
		t.Fatal("echo outlived its window")
	}
	for i := range echoMax + 10 {
		e.note(strconv.Itoa(i), "0")
	}
	if e.matches("0", "0") || !e.matches(strconv.Itoa(echoMax+9), "0") || len(e.recent) != echoMax {
		t.Fatalf("echo keeps %d", len(e.recent))
	}
}

// Without share, every tunnel has a guacd connection of its own, as before.
func TestShareSeparate(t *testing.T) {
	srv, g := shareServer(t, time.Second, nil)
	for _, share := range []string{"", shareSeparate} {
		tok := shareToken(share)
		a := openPage(t, srv, tok, tabA, 1001)
		b := openPage(t, srv, tok, tabA, 1002) // even from one tab
		for _, p := range []*tpage{a, b} {
			got := p.until("sync", "1")
			if !reflect.DeepEqual(got[0], []string{"ready", hiddenConnectionID}) {
				t.Fatalf("got %q", got)
			}
			for _, inst := range got {
				if inst[0] == shareOpcode {
					t.Fatalf("separate session sent %q", inst)
				}
			}
		}
		if c := check(t, srv, tok, tabA); !c.OK || c.Share != shareSeparate || c.Role != "operator" || c.Connected != 2 {
			t.Fatalf("check = %+v", c)
		}
		a.close()
		b.close()
	}
	if n := g.count(isOwner); n != 4 {
		t.Fatalf("%d guacd connections, want 4", n)
	}
	if n := g.count(func(c *fakeConn) bool { return !isOwner(c) }); n != 0 {
		t.Fatalf("%d joins, want none", n)
	}
	if n := g.count(func(c *fakeConn) bool { return c.connect[argReadOnly] != "" }); n != 0 {
		t.Fatalf("%d owners read-only", n)
	}
	tok := shareToken("")
	deadline := time.Now().Add(5 * time.Second)
	for check(t, srv, tok, "").Connected != 0 {
		if time.Now().After(deadline) {
			t.Fatal("separate tunnels still counted after closing")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestShareSingleOperator(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	if stA.Mode != shareSingle || !stA.Control || !stA.Layout || stA.Operator != stA.You || len(stA.People) != 1 {
		t.Fatalf("first page's state = %+v", stA)
	}
	if len(stA.You) != 4 || strings.Trim(stA.You, displayIDChars) != "" {
		t.Fatalf("display ID %q", stA.You)
	}
	anchor := owner(t, g)
	if anchor.selected != "ssh" || anchor.width != "1001" || anchor.connect[argReadOnly] != "" {
		t.Fatalf("anchor = %+v", anchor)
	}
	ca := joined(t, g, 1001)
	if ca.selected != anchor.id || ca.connect[argReadOnly] != "" {
		t.Fatalf("A joined %q read-only %q", ca.selected, ca.connect[argReadOnly])
	}

	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	if stB.Control || stB.Layout || stB.Operator != stA.You || stB.You == stA.You || len(stB.People) != 2 {
		t.Fatalf("second page's state = %+v (first %s)", stB, stA.You)
	}
	if !reflect.DeepEqual(stB.People, []statePerson{{ID: stA.You, Control: true}, {ID: stB.You}}) {
		t.Fatalf("people = %+v", stB.People)
	}
	a.state(func(st shareState) bool { return len(st.People) == 2 })
	cb := joined(t, g, 1002)
	if cb.selected != anchor.id || cb.connect[argReadOnly] != "" {
		t.Fatalf("B joined %q read-only %q", cb.selected, cb.connect[argReadOnly])
	}
	if c := check(t, srv, tok, tabC); !c.OK || c.Share != shareSingle || c.Role != "viewer" || c.Connected != 2 {
		t.Fatalf("check = %+v", c)
	}

	// A viewer's input never reaches guacd, nor its display size or a
	// terminal's look; its bookkeeping does. The streams it opens are
	// turned down, so its page does not wait on them.
	b.frame([]string{"key", "65", "1"}, []string{"mouse", "1", "2", "1"}, []string{"touch", "0", "1", "1", "1", "1", "0", "1"},
		[]string{"size", "10", "10"}, []string{"clipboard", "5", "text/plain"}, []string{"blob", "5", "aGk="},
		[]string{"end", "5"}, []string{"argv", "6", "text/plain", "color-scheme"}, []string{"file", "7", "text/plain", "x"},
		[]string{"pipe", "8", "text/plain", "p"}, []string{"audio", "9", "audio/L16"}, []string{"get", "0", "/"},
		[]string{"put", "0", "10", "text/plain", "x"}, []string{"ack", "1", "OK", "0"}, []string{"nop"},
		[]string{"", "ping", "1"}, []string{"sync", "m1"})
	if got := opcodes(cb.until(t, "sync", "m1")); !reflect.DeepEqual(got, []string{"ack", "nop", "", "sync"}) {
		t.Fatalf("guacd got %q from a viewer", got)
	}
	acks := b.until("ack", "9")
	for _, s := range []string{"5", "6", "7", "8", "9"} {
		if !hasInst(acks, "ack", s, "Not allowed", strconv.Itoa(guacStatusClientForbidden)) {
			t.Fatalf("stream %s not turned down: %q", s, acks)
		}
	}

	// A holds Shift and types, then hands control to B: guacweb lets go of
	// A's keys for A, on A's own connection.
	a.frame([]string{"key", "65505", "1"}, []string{"key", "97", "1"}, []string{"mouse", "5", "6", "1"})
	ca.until(t, "mouse", "5", "6", "1")
	a.send(shareOpcode, "give", stB.You)
	stB = b.state(func(st shareState) bool { return st.Control })
	if !stB.Layout || stB.Operator != stB.You {
		t.Fatalf("B's state after the give = %+v", stB)
	}
	stA = a.state(func(st shareState) bool { return !st.Control })
	if stA.Layout || stA.Operator != stB.You {
		t.Fatalf("A's state after the give = %+v", stA)
	}
	got := ca.until(t, "mouse", "5", "6", "0")
	if !hasInst(got, "key", "65505", "0") || !hasInst(got, "key", "97", "0") {
		t.Fatalf("A's keys were not let go of: %q", got)
	}
	for _, inst := range got {
		if inst[0] == shareOpcode {
			t.Fatalf("guacd got %q", inst)
		}
	}
	// Now B's keys go through, and A's do not.
	b.frame([]string{"key", "98", "1"}, []string{"key", "98", "0"}, []string{"size", "800", "600", "96"}, []string{"sync", "m2"})
	if got := opcodes(cb.until(t, "sync", "m2")); !reflect.DeepEqual(got, []string{"key", "key", "size", "sync"}) {
		t.Fatalf("guacd got %q from the operator", got)
	}
	a.frame([]string{"key", "99", "1"}, []string{"size", "1", "1"}, []string{"sync", "m3"})
	if got := opcodes(ca.until(t, "sync", "m3")); !reflect.DeepEqual(got, []string{"sync"}) {
		t.Fatalf("guacd got %q from a former operator", got)
	}
}

// Only the operator may give control, only to someone else in the session
// who may operate; anything else is ignored, and never reaches guacd.
func TestShareGiveRules(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	r := openPage(t, srv, shareToken(shareSingle, "read-only", "true"), tabC, 1003)
	stR := r.state(nil)
	a.state(func(st shareState) bool { return len(st.People) == 3 })
	b.state(func(st shareState) bool { return len(st.People) == 3 })

	b.send(shareOpcode, "give", stB.You)
	b.send(shareOpcode, "give", stA.You)
	r.send(shareOpcode, "give", stR.You)
	a.send(shareOpcode, "give", stA.You)
	a.send(shareOpcode, "give", "ZZZZ")
	a.send(shareOpcode, "give", stR.You)
	if low := strings.ToLower(stB.You); low != stB.You {
		a.send(shareOpcode, "give", low)
	}
	a.send(shareOpcode, "give")
	a.send(shareOpcode, "give", stB.You, "extra")
	a.send(shareOpcode, "take", stB.You)
	a.send(shareOpcode)
	// Once guacd has each page's sync, guacweb has handled what the page
	// sent before it.
	a.send("sync", "m1")
	b.send("sync", "m1")
	r.send("sync", "m1")
	ca := joined(t, g, 1001)
	for _, c := range []*fakeConn{ca, joined(t, g, 1002), joined(t, g, 1003)} {
		for _, inst := range c.until(t, "sync", "m1") {
			if inst[0] == shareOpcode {
				t.Fatalf("guacd got %q", inst)
			}
		}
	}
	// The next change anyone hears of is the one valid give.
	a.send(shareOpcode, "give", stB.You)
	for {
		st := b.state(nil)
		if st.Control {
			if st.Operator != stB.You {
				t.Fatalf("B's state = %+v", st)
			}
			break
		}
		if st.Operator != stA.You {
			t.Fatalf("operator became %s before the give", st.Operator)
		}
	}
	if st := r.state(func(st shareState) bool { return st.Operator == stB.You }); st.Control {
		t.Fatalf("read-only page has control: %+v", st)
	}
	// A former operator cannot give control any more: D does not get it
	// from A, only, later, from B.
	d := openPage(t, srv, tok, tabD, 1004)
	stD := d.state(nil)
	a.state(func(st shareState) bool { return len(st.People) == 4 })
	a.send(shareOpcode, "give", stD.You)
	a.send("sync", "m2") // once guacd has it, guacweb has handled the give
	ca.until(t, "sync", "m2")
	b.send(shareOpcode, "give", stA.You)
	for {
		st := d.state(nil)
		if st.Operator == stD.You || st.Control {
			t.Fatalf("D got control from a former operator: %+v", st)
		}
		if st.Operator == stA.You {
			break
		}
	}
	a.state(func(st shareState) bool { return st.Control })

	// In multi-operator, everyone operates already: nothing to give.
	srv2, g2 := shareServer(t, 0, nil)
	tok2 := shareToken(shareMulti)
	m1 := openPage(t, srv2, tok2, tabA, 2001)
	s1 := m1.state(nil)
	m2 := openPage(t, srv2, tok2, tabB, 2002)
	s2 := m2.state(nil)
	m1.send(shareOpcode, "give", s2.You)
	m1.frame([]string{"size", "1", "1"}, []string{"sync", "m"})
	m2.frame([]string{"size", "2", "2"}, []string{"sync", "m"})
	if got := opcodes(joined(t, g2, 2001).until(t, "sync", "m")); !reflect.DeepEqual(got, []string{"size", "sync"}) {
		t.Fatalf("first page's size: %q", got)
	}
	if got := opcodes(joined(t, g2, 2002).until(t, "sync", "m")); !reflect.DeepEqual(got, []string{"sync"}) {
		t.Fatalf("second page's size: %q", got)
	}
	_ = s1
}

// Leaving hands control to whoever joined first of those who may operate:
// at once without grace, or once a tab-less page leaves.
func TestShareHandover(t *testing.T) {
	srv, _ := shareServer(t, 0, nil)
	tok := shareToken(shareSingle)
	ro := shareToken(shareSingle, "read-only", "true")
	a := openPage(t, srv, tok, tabA, 1001)
	a.state(nil)
	r := openPage(t, srv, ro, tabB, 1002)
	stR := r.state(nil)
	if stR.Control || !stR.ReadOnly {
		t.Fatalf("read-only page's state = %+v", stR)
	}
	b := openPage(t, srv, tok, tabC, 1003)
	stB := b.state(nil)
	c := openPage(t, srv, tok, tabD, 1004)
	stC := c.state(nil)

	a.close()
	if st := b.state(func(st shareState) bool { return st.Control }); st.Operator != stB.You || len(st.People) != 3 {
		t.Fatalf("B's state = %+v", st)
	}
	c.state(func(st shareState) bool { return st.Operator == stB.You })
	b.close()
	c.state(func(st shareState) bool { return st.Control && st.Operator == stC.You })
	c.close()
	// Only read-only pages left: nobody operates.
	st := r.state(func(st shareState) bool { return len(st.People) == 1 })
	if st.Control || st.Operator != "" || st.Waiting != "" {
		t.Fatalf("read-only page alone: %+v", st)
	}
	// Until someone who may comes.
	d := openPage(t, srv, tok, "", 1005)
	if st := d.state(nil); !st.Control {
		t.Fatalf("D's state = %+v", st)
	}

	// With grace, a page without a tab ID cannot come back: no wait.
	srv2, _ := shareServer(t, time.Minute, nil)
	e := openPage(t, srv2, tok, "", 2001)
	e.state(nil)
	f := openPage(t, srv2, tok, tabB, 2002)
	stF := f.state(nil)
	e.close()
	if st := f.state(func(st shareState) bool { return len(st.People) == 1 }); !st.Control || st.Waiting != "" || st.You != stF.You {
		t.Fatalf("F's state = %+v", st)
	}
}

// The operator's tab gets control back if it comes back within grace;
// meanwhile nobody has it.
func TestShareReload(t *testing.T) {
	const grace = 500 * time.Millisecond
	srv, _ := shareServer(t, grace, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	a.close()
	st := b.state(func(st shareState) bool { return st.Waiting != "" })
	if st.Waiting != stA.You || st.Control || st.Operator != "" || len(st.People) != 1 {
		t.Fatalf("B's state while A is away = %+v", st)
	}
	if c := check(t, srv, tok, tabA); !c.OK || c.Role != "operator" || !c.Resume {
		t.Fatalf("check from A's tab = %+v", c)
	}
	if c := check(t, srv, tok, tabC); !c.OK || c.Role != "viewer" || c.Resume {
		t.Fatalf("check from another tab = %+v", c)
	}
	if c := check(t, srv, tok, tabB); !c.OK || c.Role != "viewer" || !c.Resume {
		t.Fatalf("check from B's tab = %+v", c)
	}

	a2 := openPage(t, srv, tok, tabA, 1003)
	st = a2.state(nil)
	if st.You != stA.You || !st.Control || st.Waiting != "" {
		t.Fatalf("A's state on coming back = %+v", st)
	}
	if !reflect.DeepEqual(st.People, []statePerson{{ID: stA.You, Control: true}, {ID: stB.You}}) {
		t.Fatalf("A kept its place? people = %+v", st.People)
	}
	b.state(func(st shareState) bool { return st.Operator == stA.You && st.Waiting == "" })

	// Away for longer than grace: B takes over.
	left := time.Now()
	a2.close()
	b.state(func(st shareState) bool { return st.Waiting == stA.You })
	b.state(func(st shareState) bool { return st.Control })
	if d := time.Since(left); d < grace-50*time.Millisecond {
		t.Fatalf("control moved after %v, before grace", d)
	}
	// A coming back now is a viewer, with its old ID.
	a3 := openPage(t, srv, tok, tabA, 1004)
	if st := a3.state(nil); st.Control || st.You != stA.You || st.Operator != stB.You {
		t.Fatalf("A's state after grace = %+v", st)
	}
}

// A page opened again from the same tab takes over: the old one is told
// why, and lets go of what it held.
func TestShareTabTakeover(t *testing.T) {
	srv, g := shareServer(t, time.Second, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	b.state(nil)
	ca := joined(t, g, 1001)
	a.send("key", "65507", "1")
	ca.until(t, "key", "65507", "1")

	a2 := openPage(t, srv, tok, tabA, 1003)
	wantError(t, a.ended(), guacStatusSessionConflict, "another tab")
	if got := ca.hangup(t); !hasInst(got, "key", "65507", "0") {
		t.Fatalf("old page's guacd user hung up holding Ctrl: %q", got)
	}
	st := a2.state(nil)
	if st.You != stA.You || !st.Control || len(st.People) != 2 {
		t.Fatalf("new page's state = %+v", st)
	}
	if st := b.state(func(st shareState) bool { return true }); st.Operator != stA.You || len(st.People) != 2 {
		t.Fatalf("B's state = %+v", st)
	}
	a2.send("key", "13", "1")
	joined(t, g, 1003).until(t, "key", "13", "1")
}

func TestShareExclusive(t *testing.T) {
	const grace = 300 * time.Millisecond
	srv, g := shareServer(t, grace, nil)
	tok := shareToken(shareExclusive)
	if c := check(t, srv, tok, tabA); !c.OK || c.Share != shareExclusive || c.Role != "operator" || c.Connected != 0 {
		t.Fatalf("check before = %+v", c)
	}
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	if stA.Mode != shareExclusive || !stA.Control || !stA.Layout || len(stA.People) != 1 {
		t.Fatalf("A's state = %+v", stA)
	}
	if c := check(t, srv, tok, tabB); c.OK || c.Reason != "in-use" || c.Role != "" || c.Connected != 1 {
		t.Fatalf("check while in use = %+v", c)
	}
	if c := check(t, srv, shareToken(shareExclusive, "read-only", "true"), ""); c.OK || c.Reason != "in-use" {
		t.Fatalf("check by a viewer while in use = %+v", c)
	}
	if c := check(t, srv, tok, tabA); !c.OK || !c.Resume || c.Role != "operator" {
		t.Fatalf("check from A's own tab = %+v", c)
	}
	b := openPage(t, srv, tok, tabB, 1002)
	wantError(t, b.ended(), guacStatusResourceConflict, "Someone else")
	nb := openPage(t, srv, tok, "", 1003)
	wantError(t, nb.ended(), guacStatusResourceConflict, "Someone else")

	// A reloads: the seat is A's for grace.
	a.close()
	c := waitCheck(t, srv, tok, tabB, func(c checkResult) bool { return c.Reason != "in-use" })
	if c.OK || c.Reason != "held" || c.RetryAfter < 1 || c.Connected != 0 {
		t.Fatalf("check while held = %+v", c)
	}
	b = openPage(t, srv, tok, tabB, 1004)
	wantError(t, b.ended(), guacStatusResourceConflict, "kept for the person who just left")
	a = openPage(t, srv, tok, tabA, 1005)
	if st := a.state(nil); st.You != stA.You || !st.Control {
		t.Fatalf("A back: %+v", st)
	}
	if n := g.count(isOwner); n != 1 {
		t.Fatalf("%d guacd connections, want the one", n)
	}

	// A goes for good: after grace, the next one gets in.
	a.close()
	waitCheck(t, srv, tok, tabB, func(c checkResult) bool { return c.OK })
	b = openPage(t, srv, tok, tabB, 1006)
	if st := b.state(nil); !st.Control {
		t.Fatalf("B's state = %+v", st)
	}
}

// A page without a tab ID cannot come back, so its seat is not kept; and
// without grace, the session ends with its person.
func TestShareExclusiveNoHold(t *testing.T) {
	srv, g := shareServer(t, time.Minute, nil)
	tok := shareToken(shareExclusive)
	a := openPage(t, srv, tok, "", 1001)
	a.state(nil)
	a.close()
	if c := waitCheck(t, srv, tok, tabB, func(c checkResult) bool { return c.Connected == 0 }); !c.OK {
		t.Fatalf("check after a tab-less page left = %+v", c)
	}
	b := openPage(t, srv, tok, tabB, 1002)
	if st := b.state(nil); !st.Control {
		t.Fatalf("B's state = %+v", st)
	}
	if n := g.count(isOwner); n != 1 {
		t.Fatalf("%d guacd connections, want 1", n)
	}

	srv2, g2 := shareServer(t, 0, nil)
	a = openPage(t, srv2, tok, tabA, 2001)
	a.state(nil)
	first := owner(t, g2)
	a.close()
	if got := first.hangup(t); !hasInst(got, "disconnect") {
		t.Fatalf("session's guacd connection was not ended: %q", got)
	}
	b = openPage(t, srv2, tok, tabB, 2002)
	b.state(nil)
	if n := g2.count(isOwner); n != 2 {
		t.Fatalf("%d guacd connections, want a new one", n)
	}
}

func TestShareMultiOperator(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	tok := shareToken(shareMulti)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	r := openPage(t, srv, shareToken(shareMulti, "read-only", "true"), tabC, 1003)
	stR := r.state(nil)
	if !stA.Control || !stA.Layout || !stB.Control || stB.Layout || stR.Control || stR.Layout || stB.Operator != "" {
		t.Fatalf("states: %+v %+v %+v", stA, stB, stR)
	}
	want := []statePerson{{ID: stA.You, Control: true}, {ID: stB.You, Control: true}, {ID: stR.You, ReadOnly: true}}
	if !reflect.DeepEqual(stR.People, want) {
		t.Fatalf("people = %+v", stR.People)
	}
	if c := check(t, srv, tok, tabD); !c.OK || c.Role != "operator" || c.Share != shareMulti {
		t.Fatalf("check = %+v", c)
	}
	ca, cb, cr := joined(t, g, 1001), joined(t, g, 1002), joined(t, g, 1003)
	if cr.connect[argReadOnly] != "true" {
		t.Fatalf("read-only page joined read-only %q", cr.connect[argReadOnly])
	}
	// Everyone types; the size and the terminal's look are the first's.
	for _, p := range []*tpage{a, b, r} {
		p.frame([]string{"key", "65", "1"}, []string{"key", "65", "0"}, []string{"size", "640", "480", "96"},
			[]string{"argv", "3", "text/plain", "color-scheme"}, []string{"blob", "3", "Z3JlZW4tYmxhY2s="}, []string{"end", "3"},
			[]string{"sync", "m1"})
	}
	if got := opcodes(ca.until(t, "sync", "m1")); !reflect.DeepEqual(got, []string{"key", "key", "size", "argv", "blob", "end", "sync"}) {
		t.Fatalf("first page: %q", got)
	}
	if got := opcodes(cb.until(t, "sync", "m1")); !reflect.DeepEqual(got, []string{"key", "key", "sync"}) {
		t.Fatalf("second page: %q", got)
	}
	if got := opcodes(cr.until(t, "sync", "m1")); !reflect.DeepEqual(got, []string{"sync"}) {
		t.Fatalf("read-only page: %q", got)
	}
	// The first leaves: the size is the next one's.
	a.close()
	if st := b.state(func(st shareState) bool { return st.Layout }); !st.Control {
		t.Fatalf("B's state = %+v", st)
	}
	b.frame([]string{"size", "800", "600", "96"}, []string{"sync", "m2"})
	if got := opcodes(cb.until(t, "sync", "m2")); !reflect.DeepEqual(got, []string{"size", "sync"}) {
		t.Fatalf("second page after: %q", got)
	}
}

// The mode of the sessions open on a target applies, whatever a later
// token asks for.
func TestShareFirstWins(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	sep, excl := shareToken(""), shareToken(shareExclusive)
	a := openPage(t, srv, sep, tabA, 1001)
	a.until("sync", "1")
	if c := check(t, srv, excl, tabB); !c.OK || c.Share != shareSeparate || c.Connected != 1 {
		t.Fatalf("check = %+v", c)
	}
	b := openPage(t, srv, excl, tabB, 1002)
	for _, inst := range b.until("sync", "1") {
		if inst[0] == shareOpcode {
			t.Fatalf("separate session sent %q", inst)
		}
	}
	if n := g.count(isOwner); n != 2 {
		t.Fatalf("%d own connections, want 2", n)
	}
	// Another target is another matter.
	other := openPage(t, srv, shareToken(shareExclusive, "username", "bob"), tabC, 1003)
	if st := other.state(nil); st.Mode != shareExclusive {
		t.Fatalf("bob's state = %+v", st)
	}

	a.close()
	b.close()
	deadline := time.Now().Add(5 * time.Second)
	for check(t, srv, excl, "").Share != shareExclusive {
		if time.Now().After(deadline) {
			t.Fatal("target still separate after its sessions closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c := openPage(t, srv, excl, tabA, 1004)
	c.state(nil)
	if r := check(t, srv, sep, tabB); r.OK || r.Share != shareExclusive || r.Reason != "in-use" {
		t.Fatalf("check = %+v", r)
	}
	d := openPage(t, srv, sep, tabB, 1005)
	wantError(t, d.ended(), guacStatusResourceConflict, "Someone else")
}

// A read-only token watches, read-only in guacd too, and never operates.
func TestShareReadOnly(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	ro := shareToken(shareSingle, "read-only", "true")
	if c := check(t, srv, ro, ""); !c.OK || c.Role != "viewer" {
		t.Fatalf("check = %+v", c)
	}
	r := openPage(t, srv, ro, tabA, 1001)
	st := r.state(nil)
	if st.Control || st.Layout || !st.ReadOnly || st.Operator != "" {
		t.Fatalf("state = %+v", st)
	}
	// The session's own connection is read-write even so.
	if anchor := owner(t, g); anchor.connect[argReadOnly] != "" {
		t.Fatalf("anchor read-only = %q", anchor.connect[argReadOnly])
	}
	cr := joined(t, g, 1001)
	if cr.connect[argReadOnly] != "true" {
		t.Fatalf("joined read-only = %q", cr.connect[argReadOnly])
	}
	r.frame([]string{"key", "65", "1"}, []string{"sync", "m"})
	if got := opcodes(cr.until(t, "sync", "m")); !reflect.DeepEqual(got, []string{"sync"}) {
		t.Fatalf("guacd got %q", got)
	}
	w := openPage(t, srv, shareToken(shareSingle), tabB, 1002)
	if st := w.state(nil); !st.Control {
		t.Fatalf("W's state = %+v", st)
	}
}

// The first page's colors start the session's terminal; later pages' do
// not reach guacd.
func TestShareColorScheme(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	tok := shareToken(shareSingle, "color-scheme", "green-black")
	a := dialPage(t, srv, "/websocket-tunnel?"+url.Values{"token": {tok}, "width": {"1001"}, "tab": {tabA},
		"color-scheme": {"white-black"}}.Encode(), nil)
	a.state(nil)
	b := dialPage(t, srv, "/websocket-tunnel?"+url.Values{"token": {tok}, "width": {"1002"}, "tab": {tabB},
		"color-scheme": {"gray-black"}}.Encode(), nil)
	b.state(nil)
	if got := owner(t, g).connect[argColorScheme]; got != "white-black" {
		t.Fatalf("anchor color-scheme = %q", got)
	}
	for _, w := range []int{1001, 1002} {
		if got := joined(t, g, w).connect[argColorScheme]; got != "green-black" {
			t.Fatalf("join %d color-scheme = %q, want the token's", w, got)
		}
	}
}

// When guacd ends the session, everyone is told why, admins' tunnels
// close, and the target is free for a new session.
func TestShareSessionEnds(t *testing.T) {
	srv, g := shareServer(t, time.Minute, nil)
	adm := newAdmin(t, srv)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	b.state(nil)
	list := adm.waitSessions("listed", func(s []liveSession) bool { return len(s) == 1 })
	view := adm.view(list[0].ID, false)
	view.until("sync", "1")
	anchor := owner(t, g)

	g.end(anchor.id, "error", "Aborted. See logs.", "519")
	wantError(t, a.ended(), 519, "Aborted")
	wantError(t, b.ended(), 519, "Aborted")
	view.ended()
	adm.waitSessions("empty", func(s []liveSession) bool { return len(s) == 0 })
	if c := check(t, srv, tok, tabA); !c.OK || c.Connected != 0 || c.Resume || c.Role != "operator" {
		t.Fatalf("check after = %+v", c)
	}
	c := openPage(t, srv, tok, tabA, 1003)
	if st := c.state(nil); !st.Control || len(st.People) != 1 {
		t.Fatalf("new session: %+v", st)
	}
	if n := g.count(isOwner); n != 2 {
		t.Fatalf("%d guacd connections, want a new one", n)
	}

	// guacd hangs up on the people without a word: they hear what it told
	// the session's own connection.
	second := g.find(t, "the new session", func(fc *fakeConn) bool { return isOwner(fc) && fc != anchor })
	cc := joined(t, g, 1003)
	second.send("error", "Connection to the host was lost.", "520")
	second.conn.Close()
	cc.conn.Close()
	wantError(t, c.ended(), 520, "lost")
}

// A session whose guacd connection never comes up tells its person why,
// and leaves nothing behind.
func TestShareStartFails(t *testing.T) {
	srv, g := shareServer(t, time.Minute, nil)
	fail := true
	g.mu.Lock()
	g.onConnect = func(fc *fakeConn) bool {
		g.mu.Lock()
		f := fail
		g.mu.Unlock()
		if f && isOwner(fc) {
			fc.send("error", "Authentication failed.", "769")
			fc.conn.Close()
			return false
		}
		return true
	}
	g.mu.Unlock()
	tok := shareToken(shareExclusive)
	a := openPage(t, srv, tok, tabA, 1001)
	wantError(t, a.ended(), 769, "Authentication failed")
	if c := check(t, srv, tok, tabB); !c.OK || c.Connected != 0 || c.Resume {
		t.Fatalf("check after = %+v", c)
	}
	g.mu.Lock()
	fail = false
	g.mu.Unlock()
	b := openPage(t, srv, tok, tabB, 1002)
	if st := b.state(nil); !st.Control {
		t.Fatalf("state = %+v", st)
	}

	// guacd itself down.
	srv2 := shareServerOn(t, time.Minute, nil, "127.0.0.1:1")
	for range 2 {
		p := openPage(t, srv2, tok, tabA, 1003)
		wantError(t, p.ended(), guacStatusUpstreamNotFound, "Cannot reach guacd")
	}
}

// A session outlives its last person by grace, then ends.
func TestShareGrace(t *testing.T) {
	const grace = 300 * time.Millisecond
	srv, g := shareServer(t, grace, nil)
	adm := newAdmin(t, srv)
	tok := shareToken(shareMulti)
	a := openPage(t, srv, tok, tabA, 1001)
	a.state(nil)
	anchor := owner(t, g)
	a.close()
	b := openPage(t, srv, tok, tabB, 1002)
	b.state(nil)
	if n := g.count(isOwner); n != 1 {
		t.Fatalf("%d guacd connections: the session did not outlive A", n)
	}
	left := time.Now()
	b.close()
	if got := anchor.hangup(t); !hasInst(got, "disconnect") {
		t.Fatalf("anchor sent %q", got)
	}
	if d := time.Since(left); d < grace-50*time.Millisecond {
		t.Fatalf("session ended %v after its last person, before grace", d)
	}
	adm.waitSessions("empty", func(s []liveSession) bool { return len(s) == 0 })
}

// Pages never learn guacd's connection ID or anyone's tab ID, and never
// hear guacd's word to an owner on who joins.
func TestShareHidesIDs(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	adm := newAdmin(t, srv)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	b := openPage(t, srv, tok, tabB, 1002)
	b.state(nil)
	ca := joined(t, g, 1001)
	ca.send("msg", "1", "@6fae-joined")
	ca.send("sync", "7")
	got := a.until("sync", "7")
	if !hasInst(got, "ready", hiddenConnectionID) {
		t.Fatalf("A got %q", got)
	}
	for _, inst := range got {
		s := strings.Join(inst, ",")
		if inst[0] == "msg" || strings.Contains(s, "$conn") || strings.Contains(s, tabA) || strings.Contains(s, tabB) {
			t.Fatalf("A got %q", inst)
		}
	}
	_, raw := adm.sessions()
	for _, s := range []string{"$conn", tabA, tabB, `"pw"`} {
		if strings.Contains(raw, s) {
			t.Fatalf("admin list has %q: %s", s, raw)
		}
	}
}

func TestShareAdminControl(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	adm := newAdmin(t, srv)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	b.state(nil)
	list := adm.waitSessions("listed", func(s []liveSession) bool { return len(s) == 1 })
	s := list[0]
	if s.Share != shareSingle || len(s.Participants) != 2 || s.Participants[0].Role != "operator" ||
		s.Participants[1].Role != "viewer" || s.Participants[0].ID != stA.You || s.Participants[0].Client != "127.0.0.1" ||
		!reflect.DeepEqual(s.Participants[0].Meta, metaMap{{"name", "n-" + shareSingle}}) {
		t.Fatalf("admin list = %+v", s)
	}
	anchor := owner(t, g)

	// Watching: read-only in guacd.
	view := adm.view(s.ID, false)
	view.until("sync", "1")
	cv := g.find(t, "the admin's view", func(c *fakeConn) bool { return c.width == "1280" })
	if cv.selected != anchor.id || cv.connect[argReadOnly] != "true" {
		t.Fatalf("view joined %q read-only %q", cv.selected, cv.connect[argReadOnly])
	}
	view.close()
	cv.hangup(t)

	// In control: read-write in guacd, for keyboard, pointer and
	// clipboard, never the display size or the terminal's look.
	ctl := adm.view(s.ID, true)
	ctl.until("sync", "1")
	cc := g.find(t, "the admin's control", func(c *fakeConn) bool { return c.width == "1280" && c != cv })
	if cc.selected != anchor.id || cc.connect[argReadOnly] != "" {
		t.Fatalf("control joined %q read-only %q", cc.selected, cc.connect[argReadOnly])
	}
	ctl.frame([]string{"key", "65507", "1"}, []string{"key", "99", "1"}, []string{"size", "1", "1"},
		[]string{"argv", "3", "text/plain", "font-size"}, []string{"blob", "3", "MTI="}, []string{"file", "4", "a/b", "x"},
		[]string{"mouse", "10", "20", "1"}, []string{"clipboard", "5", "text/plain"}, []string{"blob", "5", "aGk="},
		[]string{"end", "5"}, []string{shareOpcode, "give", stA.You}, []string{"sync", "m1"})
	if got := opcodes(cc.until(t, "sync", "m1")); !reflect.DeepEqual(got,
		[]string{"key", "key", "mouse", "clipboard", "blob", "end", "sync"}) {
		t.Fatalf("guacd got %q from the admin", got)
	}

	// Nobody in the session sees the admin's pointer, which guacd shows
	// every other user...
	ca := joined(t, g, 1001)
	ca.send("mouse", "10", "20", "1", "1700000000000")
	ca.send("mouse", "11", "20", "0", "1700000000001")
	ca.send("sync", "9")
	var mice [][]string
	for _, inst := range a.until("sync", "9") {
		if inst[0] == "mouse" {
			mice = append(mice, inst)
		}
	}
	if !reflect.DeepEqual(mice, [][]string{{"mouse", "11", "20", "0", "1700000000001"}}) {
		t.Fatalf("A saw pointer moves %q", mice)
	}
	// ...or hears of the admin.
	if c := check(t, srv, tok, tabC); c.Connected != 2 {
		t.Fatalf("check counts the admin: %+v", c)
	}
	c := openPage(t, srv, tok, tabC, 1003)
	if st := c.state(nil); len(st.People) != 3 {
		t.Fatalf("people = %+v", st.People)
	}
	adm.waitSessions("with one admin and three people", func(s []liveSession) bool {
		return len(s) == 1 && s[0].Viewers == 1 && len(s[0].Participants) == 3
	})

	// Leaving, the admin lets go of what it held.
	ctl.close()
	got := cc.hangup(t)
	if !hasInst(got, "key", "65507", "0") || !hasInst(got, "key", "99", "0") || !hasInst(got, "mouse", "10", "20", "0") {
		t.Fatalf("admin's guacd user hung up holding keys: %q", got)
	}
}

// An admin can take control of a separate session too; its owner does not
// see the admin's pointer either.
func TestShareAdminControlSeparate(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	adm := newAdmin(t, srv)
	a := openPage(t, srv, shareToken(""), tabA, 1001)
	a.until("sync", "1")
	list := adm.waitSessions("listed", func(s []liveSession) bool { return len(s) == 1 })
	if list[0].Share != shareSeparate || len(list[0].Participants) != 0 {
		t.Fatalf("admin list = %+v", list[0])
	}
	ctl := adm.view(list[0].ID, true)
	ctl.until("sync", "1")
	cc := g.find(t, "the admin's control", func(c *fakeConn) bool { return c.width == "1280" })
	if cc.connect[argReadOnly] != "" {
		t.Fatalf("control read-only %q", cc.connect[argReadOnly])
	}
	ctl.frame([]string{"mouse", "30", "40", "0"}, []string{"key", "65", "1"}, []string{"sync", "m"})
	cc.until(t, "sync", "m")
	ow := owner(t, g)
	ow.send("mouse", "30", "40", "0", "1")
	ow.send("mouse", "31", "40", "0", "2")
	ow.send("sync", "5")
	for _, inst := range a.until("sync", "5") {
		if inst[0] == "mouse" && inst[1] == "30" {
			t.Fatalf("owner saw the admin's pointer: %q", inst)
		}
	}
}

// guacd lets go of an owner who stopped answering, as a frozen tab or a
// sleeping computer does, and says so, but keeps its socket open until the
// owner writes again. The session ends all the same: it leaves the admin's
// list and its viewers go, instead of keeping guacd's connection up for
// nobody, which taking control would then find gone.
func TestGuacdDropsOwner(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	adm := newAdmin(t, srv)
	a := openPage(t, srv, shareToken(""), tabA, 1001)
	a.until("sync", "1")
	list := adm.waitSessions("listed", func(s []liveSession) bool { return len(s) == 1 })
	view := adm.view(list[0].ID, false)
	view.until("sync", "1")

	ow := owner(t, g)
	ow.send("error", "User is not responding.", "776")
	ow.send("disconnect")
	wantError(t, a.ended(), 776, "not responding")
	ow.hangup(t)
	adm.waitSessions("empty", func(s []liveSession) bool { return len(s) == 0 })
	view.ended()
}

// A page that stops reading ends its tunnel once a write to it has waited
// pageWriteWait, rather than leaving guacd's side of it waiting.
func TestPageStopsReading(t *testing.T) {
	old := pageWriteWait
	pageWriteWait = 200 * time.Millisecond
	t.Cleanup(func() { pageWriteWait = old })
	srv, g := shareServer(t, 0, nil)
	adm := newAdmin(t, srv)
	q := url.Values{"token": {shareToken("")}, "width": {"1001"}, "height": {"700"}}
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/websocket-tunnel?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	adm.waitSessions("listed", func(s []liveSession) bool { return len(s) == 1 })

	// Nothing reads ws: guacd's output piles up until a write to it waits
	// too long. Once guacweb hangs up, these writes fail fast.
	ow := owner(t, g)
	go func() {
		blob := strings.Repeat("A", 64*1024)
		for i := 0; i < 4096; i++ {
			ow.send("blob", "1", blob)
		}
	}()
	ow.hangup(t)
	adm.waitSessions("empty", func(s []liveSession) bool { return len(s) == 0 })
}

func TestCheckAPI(t *testing.T) {
	srv, _ := shareServer(t, 0, nil)
	req, _ := http.NewRequest("OPTIONS", srv.URL+"/api/check", nil)
	req.Header.Set("Origin", "https://manager.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "*" ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Methods"), "POST") ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "Content-Type") {
		t.Fatalf("preflight = %d %v", res.StatusCode, res.Header)
	}
	res, err = http.Get(srv.URL + "/api/check")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") == "" {
		t.Fatalf("GET = %d", res.StatusCode)
	}
	for _, c := range []struct {
		body any
		code int
		err  string
	}{
		{[]byte("{"), http.StatusBadRequest, "bad json"},
		{[]byte(`"token"`), http.StatusBadRequest, "bad json"},
		{map[string]string{}, http.StatusUnauthorized, "missing token"},
		{map[string]string{"token": "nope"}, http.StatusUnauthorized, "invalid token"},
		{map[string]string{"token": signToken(TokenPayload{Protocol: "ssh"}, []byte("other"))}, http.StatusUnauthorized, "bad signature"},
		{map[string]string{"token": signToken(TokenPayload{Protocol: "ssh", Share: "x"}, []byte(testSecret))}, http.StatusUnauthorized, "unknown share"},
		{map[string]string{"token": signToken(TokenPayload{Protocol: "ssh", Exp: 1}, []byte(testSecret))}, http.StatusUnauthorized, "expired"},
	} {
		code, _, raw := checkRaw(t, srv, c.body)
		if code != c.code || !strings.Contains(raw, c.err) {
			t.Errorf("check %v = %d %s, want %d %q", c.body, code, raw, c.code, c.err)
		}
	}
	res, err = http.Post(srv.URL+"/api/check", "application/json", strings.NewReader(`{"token":"`+shareToken(shareSingle)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", res.Header)
	}
	if want := `{"ok":true,"share":"single-operator","role":"operator","connected":0}`; strings.TrimSpace(string(raw)) != want {
		t.Fatalf("check = %s, want %s", raw, want)
	}
	// A bad tab is no tab.
	if c := check(t, srv, shareToken(shareSingle), "short"); !c.OK || c.Resume {
		t.Fatalf("check = %+v", c)
	}
}

// A shared session is recorded from its own connection: what guacd draws,
// and where anyone moved the pointer.
func TestShareRecording(t *testing.T) {
	recs := testRecordings(t, boolPtr(true))
	srv, g := shareServer(t, 0, recs)
	adm := newAdmin(t, srv)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	a.state(nil)
	list := adm.waitSessions("recorded", func(s []liveSession) bool { return len(s) == 1 && s[0].Recording != "" })
	rel := list[0].Recording
	anchor := owner(t, g)
	anchor.send("size", "0", "1024", "768")
	anchor.send("rect", "0", "0", "0", "10", "10")
	anchor.send("sync", "5")
	anchor.until(t, "sync", "5") // answered
	anchor.send("mouse", "3", "4", "1", "6")
	anchor.send("file", "8", "text/plain", "secret.txt")
	got := anchor.until(t, "ack", "8")
	if inst := got[len(got)-1]; inst[3] != strconv.Itoa(guacStatusUnsupported) {
		t.Fatalf("download answered %q", inst)
	}
	a.close()
	anchor.hangup(t)
	deadline := time.Now().Add(5 * time.Second)
	for !recs.gzipComplete(rel) {
		if time.Now().After(deadline) {
			t.Fatal("recording never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	insts := parseRecording(t, gunzipFile(t, filepath.Join(recs.dir, rel)))
	if !hasInst(insts, "rect", "0", "0", "0", "10", "10") || !hasInst(insts, "mouse", "3", "4", "1") {
		t.Fatalf("recording = %q", insts)
	}
	for _, inst := range insts {
		if inst[0] == "file" || inst[0] == "ready" {
			t.Fatalf("recording has %q", inst)
		}
	}
}

// However many pages open at once, a target gets one session and one
// operator.
func TestShareConcurrentJoins(t *testing.T) {
	const n = 20
	srv, g := shareServer(t, 0, nil)
	adm := newAdmin(t, srv)
	tok := shareToken(shareSingle)
	dial := func(i int) (*websocket.Conn, error) {
		q := url.Values{"token": {tok}, "width": {strconv.Itoa(3000 + i)}, "tab": {fmt.Sprintf("tab-%016d", i)}}
		ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/websocket-tunnel?"+q.Encode(), nil)
		return ws, err
	}

	// Pages that come and go at once: sessions start and end under them.
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ws, err := dial(i)
			if err != nil {
				t.Error(err)
				return
			}
			ws.Close()
		}()
	}
	wg.Wait()
	waitCheck(t, srv, tok, "", func(c checkResult) bool { return c.Connected == 0 })

	// Now n pages that stay, opened together.
	conns := make([]*websocket.Conn, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ws, err := dial(100 + i)
			if err != nil {
				t.Error(err)
				return
			}
			conns[i] = ws
		}()
	}
	wg.Wait()
	pages := make([]*tpage, n)
	for i, ws := range conns {
		if ws == nil {
			t.FailNow()
		}
		p := &tpage{t: t, ws: ws, insts: make(chan []string, 4096), closed: make(chan struct{})}
		go func() {
			defer close(p.closed)
			for {
				_, data, err := ws.ReadMessage()
				if err != nil {
					return
				}
				insts, err := parseFrame(data)
				if err != nil {
					p.insts <- []string{"!malformed", string(data)}
					return
				}
				for _, inst := range insts {
					p.insts <- inst
				}
			}
		}()
		t.Cleanup(p.close)
		pages[i] = p
	}
	operators := map[string]bool{}
	ids := map[string]bool{}
	for _, p := range pages {
		st := p.state(func(st shareState) bool { return len(st.People) == n })
		if st.Control {
			operators[st.You] = true
		}
		if st.Operator == "" {
			t.Fatalf("no operator: %+v", st)
		}
		ids[st.You] = true
	}
	if len(operators) != 1 || len(ids) != n {
		t.Fatalf("operators %v, %d IDs", operators, len(ids))
	}
	// All joined one guacd connection.
	sessions := map[string]bool{}
	for i := range n {
		sessions[joined(t, g, 3100+i).selected] = true
	}
	if len(sessions) != 1 {
		t.Fatalf("pages joined %v", sessions)
	}
	if c := check(t, srv, tok, ""); c.Connected != n {
		t.Fatalf("check = %+v", c)
	}
	list := adm.waitSessions("one session", func(s []liveSession) bool { return len(s) == 1 && len(s[0].Participants) == n })
	op := 0
	for _, p := range list[0].Participants {
		if p.Role == "operator" {
			op++
		}
	}
	if op != 1 {
		t.Fatalf("%d operators listed", op)
	}

	// And all leave at once.
	for _, p := range pages {
		go p.close()
	}
	adm.waitSessions("empty again", func(s []liveSession) bool { return len(s) == 0 })
	waitCheck(t, srv, tok, "", func(c checkResult) bool { return c.Connected == 0 })
}

// A stream opened while its page could may finish after control moved on;
// one opened after is turned down.
func TestShareStreamsFinish(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	ca := joined(t, g, 1001)
	a.frame([]string{"clipboard", "4", "text/plain"}, []string{"blob", "4", "aGk="})
	ca.until(t, "blob", "4", "aGk=")
	a.send(shareOpcode, "give", stB.You)
	a.state(func(st shareState) bool { return !st.Control })
	a.frame([]string{"blob", "4", "dGhlcmU="}, []string{"end", "4"}, []string{"blob", "4", "bGF0ZQ=="},
		[]string{"clipboard", "6", "text/plain"}, []string{"blob", "6", "eA=="}, []string{"sync", "m"})
	got := ca.until(t, "sync", "m")
	if !reflect.DeepEqual(opcodes(got), []string{"blob", "end", "sync"}) {
		t.Fatalf("guacd got %q", got)
	}
	a.until("ack", "6", "Not allowed")
}

// A page with the layout may change a terminal's colors, and nothing else
// of its look. A stream it keeps ready for the next change does nothing
// once the layout moved on, until it comes back.
func TestShareLookStreams(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	stA := a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	ca := joined(t, g, 1001)
	a.frame([]string{"argv", "2", "text/plain", "color-scheme"},
		[]string{"argv", "3", "text/plain", "font-size"},
		[]string{"argv", "4", "text/plain"},
		[]string{"blob", "3", "OTk="}, []string{"end", "3"},
		[]string{"sync", "m1"})
	if got := ca.until(t, "sync", "m1"); !reflect.DeepEqual(got,
		[][]string{{"argv", "2", "text/plain", "color-scheme"}, {"sync", "m1"}}) {
		t.Fatalf("guacd got %q", got)
	}
	a.until("ack", "3", "Not allowed")
	a.until("ack", "4", "Not allowed")

	a.send(shareOpcode, "give", stB.You)
	a.state(func(st shareState) bool { return !st.Layout })
	a.frame([]string{"blob", "2", "Z3JlZW4tYmxhY2s="}, []string{"end", "2"}, []string{"sync", "m2"})
	if got := ca.until(t, "sync", "m2"); !reflect.DeepEqual(opcodes(got), []string{"sync"}) {
		t.Fatalf("guacd got %q from a page without the layout", got)
	}

	b.state(func(st shareState) bool { return st.Layout })
	b.send(shareOpcode, "give", stA.You)
	a.state(func(st shareState) bool { return st.Layout })
	a.frame([]string{"blob", "2", "Z3JlZW4tYmxhY2s="}, []string{"end", "2"}, []string{"sync", "m3"})
	if got := opcodes(ca.until(t, "sync", "m3")); !reflect.DeepEqual(got, []string{"blob", "end", "sync"}) {
		t.Fatalf("guacd got %q once the layout came back", got)
	}
}

// A page that sends what is not Guacamole loses its tunnel, and nobody
// else is the worse for it.
func TestShareMalformed(t *testing.T) {
	srv, _ := shareServer(t, 0, nil)
	tok := shareToken(shareSingle)
	a := openPage(t, srv, tok, tabA, 1001)
	a.state(nil)
	b := openPage(t, srv, tok, tabB, 1002)
	stB := b.state(nil)
	a.raw([]byte("3.key,2.65"))
	a.ended()
	if st := b.state(func(st shareState) bool { return st.Control }); st.Operator != stB.You {
		t.Fatalf("B's state = %+v", st)
	}
	b.raw([]byte("x;"))
	b.ended()
}

func TestMetaKeys(t *testing.T) {
	for proto, want := range map[string]bool{
		"ssh": true, " SSH ": true, "telnet": true, "kubernetes": true,
		"rdp": false, "vnc": false, "": false,
	} {
		if got := terminalProtocol(proto); got != want {
			t.Errorf("terminalProtocol(%q) = %v", proto, got)
		}
	}
	for _, c := range []struct {
		inst []string
		want bool
	}{
		{[]string{"key", "65511", "1"}, true},
		{[]string{"key", "65512", "0"}, true},
		{[]string{"key", "99", "1"}, false},
		{[]string{"key", "65507", "1"}, false}, // Control_L
		{[]string{"key"}, false},
		{[]string{"mouse", "65511", "1"}, false},
	} {
		if got := metaKey(c.inst); got != c.want {
			t.Errorf("metaKey(%q) = %v", c.inst, got)
		}
	}

	frame := func(insts ...[]string) []byte {
		var b []byte
		for _, inst := range insts {
			b = append(b, encodeInstruction(inst...)...)
		}
		return b
	}
	for _, c := range []struct {
		name     string
		in, want []byte
	}{
		{"no keys", frame([]string{"mouse", "1", "2", "0"}, []string{"sync", "5"}), frame([]string{"mouse", "1", "2", "0"}, []string{"sync", "5"})},
		{"no Meta", frame([]string{"key", "99", "1"}, []string{"key", "99", "0"}), frame([]string{"key", "99", "1"}, []string{"key", "99", "0"})},
		{"Meta around c", frame([]string{"key", "65511", "1"}, []string{"key", "99", "1"}, []string{"key", "99", "0"}, []string{"key", "65511", "0"}),
			frame([]string{"key", "99", "1"}, []string{"key", "99", "0"})},
		{"right Meta alone", frame([]string{"key", "65512", "1"}), nil},
		{"Meta among others", frame([]string{"sync", "1"}, []string{"key", "65511", "1"}, []string{"size", "800", "600", "96"}),
			frame([]string{"sync", "1"}, []string{"size", "800", "600", "96"})},
		{"Meta's number elsewhere", frame([]string{"clipboard", "3", "text/plain"}, []string{"blob", "3", "My5rZXksNS42NTUxMSwxLjE7"}, []string{"key", "65511", "1"}),
			frame([]string{"clipboard", "3", "text/plain"}, []string{"blob", "3", "My5rZXksNS42NTUxMSwxLjE7"})},
		{"unreadable", []byte("3.key,5.65511,1.1;3.key,2.9"), []byte("3.key,5.65511,1.1;3.key,2.9")},
	} {
		if got := dropMetaKeys(c.in); string(got) != string(c.want) {
			t.Errorf("%s: dropMetaKeys(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// guacd 1.6.0's terminal ignores "c" and pastes on "v" while anyone's Meta
// is down, so no page's Meta reaches a terminal: not the owner's, nor a
// participant's, nor an admin's. A remote desktop still gets it.
func TestTerminalDropsMeta(t *testing.T) {
	srv, g := shareServer(t, 0, nil)
	meta := [][]string{{"key", "65511", "1"}, {"key", "99", "1"}, {"key", "99", "0"}, {"key", "65512", "1"}, {"key", "65512", "0"}, {"key", "65511", "0"}}
	withSync := func(id string) [][]string { return append(append([][]string{}, meta...), []string{"sync", id}) }
	keysOf := func(insts [][]string) []string {
		var out []string
		for _, inst := range insts {
			if inst[0] == "key" {
				out = append(out, inst[1]+"/"+inst[2])
			}
		}
		return out
	}
	terminalKeys := []string{"99/1", "99/0"}
	desktopKeys := []string{"65511/1", "99/1", "99/0", "65512/1", "65512/0", "65511/0"}
	vnc := signToken(TokenPayload{Protocol: "vnc", Parameters: map[string]string{"hostname": "10.0.0.8", "port": "5900"}}, []byte(testSecret))

	// The owner of a session of their own.
	a := openPage(t, srv, shareToken(""), tabA, 1001)
	a.until("sync", "1")
	ca := g.find(t, "the SSH owner", func(c *fakeConn) bool { return isOwner(c) && c.width == "1001" })
	a.frame(withSync("o1")...)
	if got := keysOf(ca.until(t, "sync", "o1")); !reflect.DeepEqual(got, terminalKeys) {
		t.Fatalf("SSH owner's keys reached guacd as %q", got)
	}
	v := openPage(t, srv, vnc, tabB, 1002)
	v.until("sync", "1")
	cv := g.find(t, "the VNC owner", func(c *fakeConn) bool { return isOwner(c) && c.width == "1002" })
	v.frame(withSync("v1")...)
	if got := keysOf(cv.until(t, "sync", "v1")); !reflect.DeepEqual(got, desktopKeys) {
		t.Fatalf("VNC owner's keys reached guacd as %q", got)
	}

	// An admin in control of each.
	adm := newAdmin(t, srv)
	list := adm.waitSessions("both listed", func(s []liveSession) bool { return len(s) == 2 })
	ownerOf := map[string]*fakeConn{"ssh": ca, "vnc": cv}
	for _, s := range list {
		ctl := adm.view(s.ID, true)
		ctl.until("sync", "1")
		cc := g.find(t, "the admin's control of "+s.Protocol, func(c *fakeConn) bool {
			return c.width == "1280" && c.connect[argReadOnly] == "" && c.selected == ownerOf[s.Protocol].id
		})
		ctl.frame(withSync("c1")...)
		want := terminalKeys
		if s.Protocol == "vnc" {
			want = desktopKeys
		}
		if got := keysOf(cc.until(t, "sync", "c1")); !reflect.DeepEqual(got, want) {
			t.Fatalf("admin's keys reached guacd's %s as %q", s.Protocol, got)
		}
		ctl.close()
	}
	a.close()
	v.close()

	// A participant with control of a shared terminal.
	tok := shareToken(shareSingle)
	p := openPage(t, srv, tok, tabA, 1003)
	p.state(func(st shareState) bool { return st.Control })
	cp := joined(t, g, 1003)
	p.frame(withSync("p1")...)
	if got := keysOf(cp.until(t, "sync", "p1")); !reflect.DeepEqual(got, terminalKeys) {
		t.Fatalf("participant's keys reached guacd as %q", got)
	}
}
