package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"
)

func TestFilterViewerInput(t *testing.T) {
	in := string(encodeInstruction("key", "65307", "1")) +
		string(encodeInstruction("sync", "123")) +
		string(encodeInstruction("mouse", "10", "10", "1")) +
		string(encodeInstruction("size", "800", "600")) +
		string(encodeInstruction("clipboard", "0", "text/plain")) +
		string(encodeInstruction("", "ping", "1")) +
		string(encodeInstruction("ack", "1", "OK", "0")) +
		string(encodeInstruction("nop")) +
		string(encodeInstruction("disconnect"))
	got, err := filterViewerInput([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := string(encodeInstruction("sync", "123")) +
		string(encodeInstruction("", "ping", "1")) +
		string(encodeInstruction("ack", "1", "OK", "0")) +
		string(encodeInstruction("nop")) +
		string(encodeInstruction("disconnect"))
	if string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got, err := filterViewerInput(encodeInstruction("key", "1", "1")); err != nil || len(got) != 0 {
		t.Fatalf("input-only frame: %q, %v", got, err)
	}
	if _, err := filterViewerInput([]byte("4.sync,3.12")); err == nil {
		t.Fatal("truncated frame accepted")
	}
}

// fakeGuacd speaks just enough of guacd's handshake: it answers `select` with
// `args`, collects the client's handshake up to `connect`, replies
// `ready,$conn-<n>` (a join: the ID it selected) and `sync,1`, and then
// records whatever the client sends.
type fakeGuacd struct {
	ln net.Listener

	mu     sync.Mutex
	conns  []*fakeConn
	owners int // connections made, for their IDs
	// onConnect, if set, sees each user once it sent `connect`. Unless it
	// returns true, the fake sends it nothing more: onConnect answers.
	onConnect func(*fakeConn) bool
}

// fakeConn is one user of guacd: an owner, or one who joined connection id.
type fakeConn struct {
	selected string
	connect  []string
	width    string // the handshake's, to tell users apart
	id       string // the guacd connection the user is in
	conn     net.Conn
	insts    chan []string // closed when the client hangs up
	wmu      sync.Mutex
	// greeted is closed once guacd answered connect. Tests speak for guacd
	// only after, as guacd would.
	greeted chan struct{}
}

// waitGreeted waits until guacd answered c's connect.
func (c *fakeConn) waitGreeted(t *testing.T) {
	t.Helper()
	select {
	case <-c.greeted:
	case <-time.After(5 * time.Second):
		t.Fatalf("guacd user %s never greeted", c.id)
	}
}

// send sends the client one instruction, as guacd would.
func (c *fakeConn) send(parts ...string) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.conn.Write(encodeInstruction(parts...))
}

// next returns the next instruction the client sent, or nil once it hung up.
func (c *fakeConn) next(t *testing.T) []string {
	t.Helper()
	select {
	case inst, ok := <-c.insts:
		if !ok {
			return nil
		}
		return inst
	case <-time.After(5 * time.Second):
		t.Fatalf("guacd user %s (%s) got nothing for 5s", c.id, c.width)
		return nil
	}
}

// until returns what the client sent up to and including the first
// instruction with opcode op whose arguments start with args.
func (c *fakeConn) until(t *testing.T, op string, args ...string) [][]string {
	t.Helper()
	var got [][]string
	for {
		inst := c.next(t)
		if inst == nil {
			t.Fatalf("guacd user %s (%s) hung up before %s %v, after %v", c.id, c.width, op, args, got)
		}
		got = append(got, inst)
		if inst[0] == op && len(inst)-1 >= len(args) && reflect.DeepEqual(inst[1:1+len(args)], args) {
			return got
		}
	}
}

// hangup waits for the client to hang up, and returns what it sent before.
func (c *fakeConn) hangup(t *testing.T) [][]string {
	t.Helper()
	var got [][]string
	for {
		inst := c.next(t)
		if inst == nil {
			return got
		}
		got = append(got, inst)
	}
}

// find waits for a user that pred picks.
func (g *fakeGuacd) find(t *testing.T, what string, pred func(*fakeConn) bool) *fakeConn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		for _, c := range g.conns {
			if pred(c) {
				g.mu.Unlock()
				c.waitGreeted(t)
				return c
			}
		}
		g.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("guacd never got %s", what)
	return nil
}

// count says how many users pred picks.
func (g *fakeGuacd) count(pred func(*fakeConn) bool) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, c := range g.conns {
		if pred(c) {
			n++
		}
	}
	return n
}

// end ends guacd connection id: every user in it is sent inst, if given,
// and hung up on.
func (g *fakeGuacd) end(id string, inst ...string) {
	g.mu.Lock()
	var cs []*fakeConn
	for _, c := range g.conns {
		if c.id == id {
			cs = append(cs, c)
		}
	}
	g.mu.Unlock()
	for _, c := range cs {
		<-c.greeted
		if len(inst) > 0 {
			c.send(inst...)
		}
		c.conn.Close()
	}
}

var fakeArgs = []string{"VERSION_1_5_0", "hostname", "port", "read-only", "color-scheme"}

func newFakeGuacd(t *testing.T) *fakeGuacd {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGuacd{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go g.serve(c)
		}
	}()
	return g
}

func (g *fakeGuacd) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	sel, err := readInstruction(r)
	if err != nil || sel[0] != "select" {
		return
	}
	c.Write(encodeInstruction(append([]string{"args"}, fakeArgs...)...))
	fc := &fakeConn{selected: sel[1], conn: c, insts: make(chan []string, 1024), greeted: make(chan struct{})}
	for fc.connect == nil {
		inst, err := readInstruction(r)
		if err != nil {
			return
		}
		switch inst[0] {
		case "connect":
			fc.connect = inst[1:]
		case "size":
			if len(inst) >= 2 {
				fc.width = inst[1]
			}
		}
	}
	g.mu.Lock()
	if strings.HasPrefix(sel[1], "$") {
		fc.id = sel[1]
	} else {
		g.owners++
		fc.id = "$conn-" + strconv.Itoa(g.owners)
	}
	g.conns = append(g.conns, fc)
	onConnect := g.onConnect
	g.mu.Unlock()
	if onConnect == nil || onConnect(fc) {
		fc.send("ready", fc.id)
		fc.send("sync", "1")
	}
	close(fc.greeted)
	for {
		inst, err := readInstruction(r)
		if err != nil {
			close(fc.insts)
			return
		}
		fc.insts <- inst
	}
}

func (g *fakeGuacd) conn(t *testing.T, i int) *fakeConn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		if len(g.conns) > i {
			c := g.conns[i]
			g.mu.Unlock()
			c.waitGreeted(t)
			return c
		}
		g.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("guacd connection %d never arrived", i)
	return nil
}

// readUntil reads WebSocket frames until one contains an instruction with
// the given opcode.
func readUntil(t *testing.T, ws *websocket.Conn, opcode string) []string {
	t.Helper()
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer ws.SetReadDeadline(time.Time{})
	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for %q: %v", opcode, err)
		}
		r := bufio.NewReader(bytes.NewReader(data))
		for {
			inst, err := readInstruction(r)
			if err != nil {
				break
			}
			if inst[0] == opcode {
				return inst
			}
		}
	}
}

const testSecret = "18526c3504629cad83b6c247a40e93f9"

func TestAdminLoginProof(t *testing.T) {
	secret := []byte(testSecret)
	now := time.Unix(1_800_000_000, 0)
	a := newAdminAuth(secret)
	a.now = func() time.Time { return now }

	good := mintAdminLogin(secret, now.Add(10*time.Second))
	if !strings.HasPrefix(good, "1800000010.") {
		t.Fatalf("proof %q does not start with its exp", good)
	}
	if err := a.redeemLogin(good); err != nil {
		t.Fatalf("fresh proof: %v", err)
	}
	if err := a.redeemLogin(good); err != errLoginUsed {
		t.Fatalf("replay: %v, want %v", err, errLoginUsed)
	}
	// The same MAC in upper-case hex is the same proof.
	if err := a.redeemLogin(good[:len(good)-64] + strings.ToUpper(good[len(good)-64:])); err != errLoginUsed {
		t.Fatalf("upper-case replay: %v, want %v", err, errLoginUsed)
	}

	// The minter picks exp; the proof works through that second.
	for _, c := range []struct {
		exp  time.Time
		want error
	}{
		{now, nil},
		{now.Add(30 * 24 * time.Hour), nil},
		{now.Add(-time.Second), errLoginExpired},
		{now.Add(-time.Hour), errLoginExpired},
	} {
		if err := a.redeemLogin(mintAdminLogin(secret, c.exp)); err != c.want {
			t.Fatalf("exp %v: %v, want %v", c.exp.Sub(now), err, c.want)
		}
	}

	// exp 0 never expires, and still works only once.
	forever := mintAdminLogin(secret, time.Time{})
	if !strings.HasPrefix(forever, "0.") {
		t.Fatalf("never-expiring proof %q does not start with 0", forever)
	}
	now = now.Add(100 * 365 * 24 * time.Hour)
	if err := a.redeemLogin(forever); err != nil {
		t.Fatalf("never-expiring proof: %v", err)
	}
	if err := a.redeemLogin(forever); err != errLoginUsed {
		t.Fatalf("never-expiring replay: %v, want %v", err, errLoginUsed)
	}

	if err := a.redeemLogin(mintAdminLogin([]byte("other"), now)); err != errLoginSignature {
		t.Fatalf("other secret: %v", err)
	}
	parts := strings.Split(good, ".")
	exp, nonce, sig := parts[0], parts[1], parts[2]
	for _, bad := range []string{
		"", "a.b.c", exp + "." + nonce, exp + ".short." + sig, exp + "." + nonce + ".zz",
		"+" + exp + "." + nonce + "." + sig, "-1." + nonce + "." + sig, exp + "." + nonce + "." + sig + ".x",
	} {
		if err := a.redeemLogin(bad); err != errLoginMalformed {
			t.Fatalf("%q: %v, want malformed", bad, err)
		}
	}

	// Used proofs are forgotten once expired; never-expiring ones are kept.
	if err := a.redeemLogin(mintAdminLogin(secret, now)); err != nil {
		t.Fatal(err)
	}
	if len(a.used) != 2 {
		t.Fatalf("used set holds %d proofs, want 2 (never-expiring + current)", len(a.used))
	}
}

func TestAdminSessionCookieValue(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := newAdminAuth([]byte(testSecret))
	a.now = func() time.Time { return now }

	s, exp := a.issueSession()
	if want := now.Add(7 * 24 * time.Hour); !exp.Equal(want) {
		t.Fatalf("exp = %v, want %v", exp, want)
	}
	if got, ok := a.checkSession(s); !ok || !got.Equal(exp) {
		t.Fatalf("fresh session: %v %v", got, ok)
	}
	// Signing in again later pushes expiry out.
	now = now.Add(24 * time.Hour)
	s2, exp2 := a.issueSession()
	if !exp2.Equal(exp.Add(24 * time.Hour)) {
		t.Fatalf("re-login exp = %v", exp2)
	}
	now = exp.Add(time.Second)
	if _, ok := a.checkSession(s); ok {
		t.Fatal("expired session accepted")
	}
	if _, ok := a.checkSession(s2); !ok {
		t.Fatal("newer session rejected")
	}
	_, sig, _ := strings.Cut(s2, ".")
	if _, ok := a.checkSession("99999999999." + sig); ok {
		t.Fatal("forged exp accepted")
	}
	b := newAdminAuth([]byte("other"))
	b.now = a.now
	if _, ok := b.checkSession(s2); ok {
		t.Fatal("session survived a secret change")
	}
	if a.csrf(s2) == a.csrf(s) || a.csrf(s2) == b.csrf(s2) {
		t.Fatal("csrf token not bound to session and secret")
	}
}

// adminLogin posts a login proof to srv and returns the response and its
// decoded body.
func adminLogin(t *testing.T, srv *httptest.Server, proof string) (*http.Response, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"login": proof})
	res, err := http.Post(srv.URL+"/admin/login", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	json.NewDecoder(res.Body).Decode(&body)
	return res, body
}

func TestAdminLoginHTTP(t *testing.T) {
	secret := []byte(testSecret)
	srv := httptest.NewServer(newMux(fstest.MapFS{}, time.Now(), secret, "127.0.0.1:1", testRecordings(t, nil)))
	defer srv.Close()

	// The page itself needs no session.
	res, err := http.Get(srv.URL + "/admin")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin: %v %v", res, err)
	}

	proof := mintAdminLogin(secret, time.Now().Add(10*time.Second))
	res, body := adminLogin(t, srv, proof)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login = %d %v", res.StatusCode, body)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == adminCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode ||
		cookie.Path != "/admin" || cookie.MaxAge != 7*24*3600 || cookie.Secure {
		t.Fatalf("cookie = %+v", cookie)
	}
	if exp := int64(body["exp"].(float64)); exp < time.Now().Add(7*24*time.Hour-time.Minute).Unix() {
		t.Fatalf("exp = %d", exp)
	}

	// Each failure says why, with the server clock for the browser to retry.
	for _, c := range []struct {
		proof string
		code  int
		err   string
	}{
		{proof, http.StatusUnauthorized, "already used"},
		{mintAdminLogin(secret, time.Now().Add(-time.Minute)), http.StatusUnauthorized, "expired"},
		{mintAdminLogin([]byte("wrong"), time.Now().Add(time.Minute)), http.StatusUnauthorized, "bad signature"},
		{"nope", http.StatusBadRequest, "malformed"},
	} {
		res, body := adminLogin(t, srv, c.proof)
		if res.StatusCode != c.code || body["error"] != c.err || body["now"] == nil {
			t.Fatalf("%q → %d %v, want %d %s", c.proof, res.StatusCode, body, c.code, c.err)
		}
		if len(res.Cookies()) != 0 {
			t.Fatalf("failed login set a cookie")
		}
	}

	get := func(c *http.Cookie) (int, map[string]any) {
		req, _ := http.NewRequest("GET", srv.URL+"/admin/sessions", nil)
		if c != nil {
			req.AddCookie(c)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body map[string]any
		json.NewDecoder(res.Body).Decode(&body)
		return res.StatusCode, body
	}
	if code, body := get(nil); code != http.StatusUnauthorized || body["now"] == nil {
		t.Fatalf("no cookie → %d %v", code, body)
	}
	if code, _ := get(&http.Cookie{Name: adminCookie, Value: "1.AAAA"}); code != http.StatusUnauthorized {
		t.Fatalf("forged cookie → %d", code)
	}
	code, body := get(cookie)
	if code != http.StatusOK || body["csrf"] == "" || body["exp"] == nil {
		t.Fatalf("with cookie → %d %v", code, body)
	}

	// Logout expires the cookie.
	req, _ := http.NewRequest("POST", srv.URL+"/admin/logout", nil)
	req.AddCookie(cookie)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if cs := res.Cookies(); res.StatusCode != http.StatusNoContent || len(cs) != 1 || cs[0].MaxAge >= 0 {
		t.Fatalf("logout → %d %v", res.StatusCode, cs)
	}

	// Behind a TLS-terminating proxy the cookie is Secure.
	b, _ := json.Marshal(map[string]string{"login": mintAdminLogin(secret, time.Now().Add(10*time.Second))})
	req, _ = http.NewRequest("POST", srv.URL+"/admin/login", bytes.NewReader(b))
	req.Header.Set("X-Forwarded-Proto", "https")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	// Over HTTPS it also works framed by another site: SameSite=None,
	// partitioned per top-level site.
	if cs := res.Cookies(); len(cs) != 1 || !cs[0].Secure || !cs[0].HttpOnly ||
		cs[0].SameSite != http.SameSiteNoneMode || cs[0].Path != "/admin" {
		t.Fatalf("https login cookie = %v", cs)
	}
	if v := res.Header.Get("Set-Cookie"); !strings.HasSuffix(v, "; Partitioned") {
		t.Fatalf("https login cookie is not partitioned: %q", v)
	}
	// Logging out clears that same (partitioned) cookie.
	req, _ = http.NewRequest("POST", srv.URL+"/admin/logout", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if v := res.Header.Get("Set-Cookie"); !strings.Contains(v, "Max-Age=0") || !strings.HasSuffix(v, "; SameSite=None; Partitioned") {
		t.Fatalf("https logout cookie = %q", v)
	}
}

func TestAdminWatchSession(t *testing.T) {
	secret := []byte(testSecret)
	g := newFakeGuacd(t)
	srv := httptest.NewServer(newMux(fstest.MapFS{}, time.Now(), secret, g.ln.Addr().String(), testRecordings(t, nil)))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	// An owner opens a session.
	tok := signToken(TokenPayload{
		Protocol:   "vnc",
		Title:      "Lab 1",
		Parameters: map[string]string{"hostname": "10.0.0.5", "port": "5900", "username": "alice", "password": "pw"},
	}, secret)
	owner, _, err := websocket.DefaultDialer.Dial(wsURL+"/websocket-tunnel?token="+tok, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	// guacd's connection ID lets anyone who reaches guacd join: never sent.
	if got := readUntil(t, owner, "ready"); got[1] != hiddenConnectionID {
		t.Fatalf("owner ready = %v, want %s", got, hiddenConnectionID)
	}

	res, _ := adminLogin(t, srv, mintAdminLogin(secret, time.Now().Add(10*time.Second)))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", res.StatusCode)
	}
	cookie := res.Cookies()[0]

	list := func() ([]map[string]any, string, string) {
		req, _ := http.NewRequest("GET", srv.URL+"/admin/sessions", nil)
		req.AddCookie(cookie)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var body struct {
			Sessions []map[string]any
			CSRF     string
		}
		if err := json.Unmarshal(raw, &body); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("list = %d %s", res.StatusCode, raw)
		}
		return body.Sessions, body.CSRF, string(raw)
	}
	sessions, csrf, raw := list()
	if len(sessions) != 1 {
		t.Fatalf("list = %s", raw)
	}
	s := sessions[0]
	for k, want := range map[string]any{
		"protocol": "vnc", "title": "Lab 1", "hostname": "10.0.0.5",
		"port": "5900", "username": "alice", "client": "127.0.0.1", "viewers": float64(0),
	} {
		if s[k] != want {
			t.Fatalf("session[%s] = %v, want %v", k, s[k], want)
		}
	}
	if strings.Contains(raw, "$conn") || strings.Contains(raw, "pw") {
		t.Fatalf("list leaks guacd ID or password: %s", raw)
	}
	id := s["id"].(string)

	// Viewer tunnel needs the cookie and the csrf token.
	dialView := func(c *http.Cookie, csrf, id string) (*websocket.Conn, int) {
		q := url.Values{"csrf": {csrf}, "id": {id}, "image": {"image/png"}}
		h := http.Header{}
		if c != nil {
			h.Set("Cookie", c.Name+"="+c.Value)
		}
		conn, res, err := websocket.DefaultDialer.Dial(wsURL+"/admin/websocket-tunnel?"+q.Encode(), h)
		if err != nil {
			if res == nil {
				t.Fatal(err)
			}
			return nil, res.StatusCode
		}
		return conn, http.StatusSwitchingProtocols
	}
	for _, c := range []struct {
		cookie *http.Cookie
		csrf   string
		id     string
		want   int
	}{
		{nil, csrf, id, http.StatusUnauthorized},
		{cookie, "", id, http.StatusForbidden},
		{cookie, strings.Repeat("0", 64), id, http.StatusForbidden},
		{cookie, csrf, "nope", http.StatusNotFound},
	} {
		if _, code := dialView(c.cookie, c.csrf, c.id); code != c.want {
			t.Fatalf("view(cookie=%v csrf=%q id=%q) = %d, want %d", c.cookie != nil, c.csrf, c.id, code, c.want)
		}
	}

	viewer, code := dialView(cookie, csrf, id)
	if code != http.StatusSwitchingProtocols {
		t.Fatalf("view = %d", code)
	}
	defer viewer.Close()
	readUntil(t, viewer, "ready")

	// guacweb joined guacd's connection read-only.
	vc := g.conn(t, 1)
	if vc.selected != "$conn-1" {
		t.Fatalf("viewer selected %q, want $conn-1", vc.selected)
	}
	wantConnect := []string{"", "", "", "true", ""} // VERSION_1_5_0, hostname, port, read-only, color-scheme
	if !reflect.DeepEqual(vc.connect, wantConnect) {
		t.Fatalf("viewer connect = %q, want %q", vc.connect, wantConnect)
	}
	if sessions, _, _ := list(); sessions[0]["viewers"] != float64(1) {
		t.Fatalf("viewers = %v", sessions[0]["viewers"])
	}

	// Input from the viewer never reaches guacd; sync does.
	frame := string(encodeInstruction("key", "65307", "1")) +
		string(encodeInstruction("mouse", "1", "1", "1")) +
		string(encodeInstruction("sync", "1"))
	viewer.WriteMessage(websocket.TextMessage, []byte(frame))
	viewer.WriteMessage(websocket.TextMessage, encodeInstruction("size", "10", "10"))
	viewer.WriteMessage(websocket.TextMessage, encodeInstruction("nop"))
	for _, want := range []string{"sync", "nop"} {
		select {
		case inst := <-vc.insts:
			if inst[0] != want {
				t.Fatalf("guacd got %v from viewer, want %s", inst, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("guacd never got %s", want)
		}
	}

	// The owner leaving ends the session and drops its viewers.
	owner.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if sessions, _, _ := list(); len(sessions) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session still listed after owner left")
		}
		time.Sleep(20 * time.Millisecond)
	}
	viewer.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		if _, _, err := viewer.ReadMessage(); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("viewer tunnel still open after owner left")
			}
			break
		}
	}
	if _, code := dialView(cookie, csrf, id); code != http.StatusNotFound {
		t.Fatalf("view after close = %d", code)
	}
}

func TestOwnerInputForwarded(t *testing.T) {
	secret := []byte("s")
	g := newFakeGuacd(t)
	srv := httptest.NewServer(newMux(fstest.MapFS{}, time.Now(), secret, g.ln.Addr().String(), testRecordings(t, nil)))
	defer srv.Close()
	tok := signToken(TokenPayload{Protocol: "ssh", Parameters: map[string]string{"hostname": "h"}}, secret)
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/websocket-tunnel?token="+tok, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	readUntil(t, ws, "ready")
	ws.WriteMessage(websocket.TextMessage, encodeInstruction("key", "65", "1"))
	select {
	case inst := <-g.conn(t, 0).insts:
		if inst[0] != "key" {
			t.Fatalf("guacd got %v", inst)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("owner key never reached guacd")
	}
}

// The session page may start a terminal with the colors its user picked: a
// color-scheme on the tunnel replaces the token's, up to maxColorScheme bytes.
// Neither a viewer's nor a read-only session's reaches guacd.
func TestColorSchemeFromPage(t *testing.T) {
	secret := []byte("s")
	g := newFakeGuacd(t)
	srv := httptest.NewServer(newMux(fstest.MapFS{}, time.Now(), secret, g.ln.Addr().String(), testRecordings(t, nil)))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	tok := signToken(TokenPayload{Protocol: "ssh", Parameters: map[string]string{
		"hostname": "h", "color-scheme": "green-black"}}, secret)
	open := func(query string) *websocket.Conn {
		ws, _, err := websocket.DefaultDialer.Dial(wsURL+"/websocket-tunnel?token="+tok+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		readUntil(t, ws, "ready")
		return ws
	}

	// Without one, the token's. A viewer asking for one changes nothing.
	owner := open("")
	defer owner.Close()
	if got := g.conn(t, 0).connect[4]; got != "green-black" {
		t.Fatalf("guacd got color-scheme %q, want the token's", got)
	}
	res, _ := adminLogin(t, srv, mintAdminLogin(secret, time.Now().Add(10*time.Second)))
	cookie := res.Cookies()[0]
	req, _ := http.NewRequest("GET", srv.URL+"/admin/sessions", nil)
	req.AddCookie(cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Sessions []struct{ ID string }
		CSRF     string
	}
	json.NewDecoder(res.Body).Decode(&body)
	res.Body.Close()
	if len(body.Sessions) != 1 {
		t.Fatalf("sessions = %+v", body.Sessions)
	}
	q := url.Values{"csrf": {body.CSRF}, "id": {body.Sessions[0].ID}, "color-scheme": {"white-black"}}
	h := http.Header{}
	h.Set("Cookie", cookie.Name+"="+cookie.Value)
	viewer, _, err := websocket.DefaultDialer.Dial(wsURL+"/admin/websocket-tunnel?"+q.Encode(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.Close()
	readUntil(t, viewer, "ready")
	if got := g.conn(t, 1).connect[4]; got != "" {
		t.Fatalf("viewer's color-scheme reached guacd: %q", got)
	}

	for i, c := range []struct{ query, want string }{
		{"&color-scheme=", "green-black"},
		{"&color-scheme=" + url.QueryEscape("foreground: rgb:83/94/96; background: rgb:00/2b/36"),
			"foreground: rgb:83/94/96; background: rgb:00/2b/36"},
		{"&color-scheme=" + strings.Repeat("x", maxColorScheme), strings.Repeat("x", maxColorScheme)},
		{"&color-scheme=" + strings.Repeat("x", maxColorScheme+1), "green-black"},
	} {
		ws := open(c.query)
		if got := g.conn(t, i+2).connect[4]; got != c.want {
			t.Errorf("%.40q: guacd got color-scheme %.40q, want %.40q", c.query, got, c.want)
		}
		ws.Close()
	}

	ro := signToken(TokenPayload{Protocol: "ssh", Parameters: map[string]string{
		"hostname": "h", "read-only": "true"}}, secret)
	ws, _, err := websocket.DefaultDialer.Dial(wsURL+"/websocket-tunnel?token="+ro+"&color-scheme=white-black", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	readUntil(t, ws, "ready")
	if got := g.conn(t, 6).connect[4]; got != "" {
		t.Fatalf("read-only session's color-scheme reached guacd: %q", got)
	}
}
