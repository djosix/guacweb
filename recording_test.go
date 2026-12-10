package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"
)

func boolPtr(b bool) *bool { return &b }

func httptestServer(t *testing.T, h http.Handler) *httptest.Server {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// testRecordings returns a store in a fresh directory, without a size limit.
func testRecordings(t *testing.T, env *bool) *recordingStore {
	t.Helper()
	s, err := newRecordingStore(recordingConfig{Dir: t.TempDir(), Env: env})
	if err != nil {
		t.Fatal(err)
	}
	// Let recordings finish before the directory is removed.
	t.Cleanup(func() { s.closeAll(5 * time.Second) })
	return s
}

func parseRecording(t *testing.T, data []byte) [][]string {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(data))
	var out [][]string
	for {
		inst, err := readInstruction(br)
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("bad recording %q: %v", data, err)
		}
		out = append(out, inst)
	}
}

func gunzipFile(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var buf bytes.Buffer
	if err := copyGunzip(&buf, f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseByteSize(t *testing.T) {
	for in, want := range map[string]int64{
		"0": 0, "1024": 1024, "10GiB": 10 << 30, "10G": 10 << 30, "10gb": 10 << 30,
		"500M": 500 << 20, "500MiB": 500 << 20, "1.5K": 1536, " 2 TiB ": 2 << 40, "3k": 3072,
	} {
		if got, err := parseByteSize(in); err != nil || got != want {
			t.Errorf("parseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "-1", "abc", "10X", "GiB", "1e30", "NaN", "Inf"} {
		if _, err := parseByteSize(in); err == nil {
			t.Errorf("parseByteSize(%q) accepted", in)
		}
	}
}

func TestRecordingFileName(t *testing.T) {
	at := time.Date(2026, 12, 7, 15, 30, 12, 0, time.FixedZone("", 8*3600))
	for _, c := range []struct {
		m    recordingMeta
		want string
	}{
		{recordingMeta{Session: "3f9c2a1b77", Protocol: "rdp", Hostname: "10.0.0.5", Port: "3389", Username: "alice", Started: at},
			"20261207-153012+0800_rdp_alice@10.0.0.5_3389_3f9c2a1b.guac.gz"},
		{recordingMeta{Session: "abcdef0123", Protocol: "ssh", Hostname: "fe80::1", Username: `CORP\bob smith`, Started: at},
			"20261207-153012+0800_ssh_CORP-bob-smith@fe80-1_abcdef01.guac.gz"},
		{recordingMeta{Session: "abcdef0123", Protocol: "vnc", Hostname: "../../etc", Port: "59/00", Username: "林小明", Started: at},
			"20261207-153012+0800_vnc_林小明@etc_59-00_abcdef01.guac.gz"},
		{recordingMeta{Session: "abcdef0123", Protocol: "vnc", Started: at},
			"20261207-153012+0800_vnc_abcdef01.guac.gz"},
		{recordingMeta{Session: "abcdef0123", Protocol: "kubernetes", Username: "alice", Port: "443", Started: at},
			"20261207-153012+0800_kubernetes_abcdef01.guac.gz"},
	} {
		if got := recordingFileName(c.m); got != c.want {
			t.Errorf("recordingFileName(%+v) = %q, want %q", c.m, got, c.want)
		}
	}
	long := recordingFileName(recordingMeta{Session: "abcdef0123", Protocol: strings.Repeat("p", 100),
		Hostname: strings.Repeat("主機", 100), Username: strings.Repeat("u", 300), Port: "1", Started: at})
	if len(long) > 200 || !utf8ValidName(long) {
		t.Errorf("long name %q (%d bytes)", long, len(long))
	}
}

func utf8ValidName(s string) bool {
	return !strings.ContainsAny(s, "/\\\x00") && strings.ToValidUTF8(s, "?") == s
}

func TestRecordingModes(t *testing.T) {
	for _, c := range []struct {
		env     *bool
		mode    string
		enabled bool
	}{
		{nil, recordingDefault, false},
		{boolPtr(true), recordingDefault, true},
		{boolPtr(false), recordingDefault, false},
		{nil, recordingOn, true},
		{boolPtr(false), recordingOn, true},
		{boolPtr(true), recordingOff, false},
	} {
		dir := t.TempDir()
		s, err := newRecordingStore(recordingConfig{Dir: dir, Env: c.env})
		if err != nil {
			t.Fatal(err)
		}
		if c.mode != recordingDefault {
			if _, err := s.setMode(c.mode); err != nil {
				t.Fatal(err)
			}
		}
		if st := s.settings(); st.Enabled != c.enabled || st.Mode != c.mode {
			t.Errorf("env=%v mode=%s: settings %+v, want enabled=%v", c.env, c.mode, st, c.enabled)
		}
		// The admin's choice outlives a restart.
		s2, err := newRecordingStore(recordingConfig{Dir: dir, Env: c.env})
		if err != nil {
			t.Fatal(err)
		}
		if st := s2.settings(); st.Enabled != c.enabled || st.Mode != c.mode {
			t.Errorf("env=%v mode=%s after restart: %+v", c.env, c.mode, st)
		}
	}
	s := testRecordings(t, nil)
	if _, err := s.setMode("maybe"); !errors.Is(err, errBadRecordingMode) {
		t.Fatalf("setMode(maybe) = %v", err)
	}
	if st := s.settings(); st.Env != "" || st.Default {
		t.Fatalf("unset env: %+v", st)
	}
	if st := testRecordings(t, boolPtr(true)).settings(); st.Env != "on" || !st.Default || !st.Enabled {
		t.Fatalf("env on: %+v", st)
	}

	// A bad settings file is an error, not a silent default.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, recordingSettingsName), []byte(`{"mode":"sometimes"}`), 0o600)
	if _, err := newRecordingStore(recordingConfig{Dir: dir}); err == nil {
		t.Fatal("bad settings file accepted")
	}
}

func TestRecordingOutput(t *testing.T) {
	s := testRecordings(t, boolPtr(true))
	started := time.Date(2026, 12, 7, 15, 30, 12, 0, time.FixedZone("", 8*3600))
	r := s.start(recordingMeta{Session: "0123456789abcdef", Protocol: "vnc", Hostname: "10.0.0.5",
		Port: "5900", Username: "alice", Client: "1.2.3.4", Started: started})
	if r == nil {
		t.Fatal("not recording")
	}
	if r.rel != "20261207-153012+0800_vnc_alice@10.0.0.5_5900_01234567.guac.gz" {
		t.Fatalf("name %q", r.rel)
	}
	batch := func(insts ...[]string) {
		encs := make([][]byte, len(insts))
		for i, in := range insts {
			encs[i] = encodeInstruction(in...)
		}
		r.output(insts, encs)
	}
	batch([]string{"ready", "$secret-connection-id"}, []string{"name", "desk"},
		[]string{"size", "0", "1024", "768"},
		[]string{"img", "1", "14", "0", "image/png", "0", "0"}, []string{"blob", "1", "AAAA"}, []string{"end", "1"},
		[]string{"audio", "2", "audio/L16;rate=44100,channels=2"}, []string{"blob", "2", "U09VTkQ="},
		[]string{"clipboard", "3", "text/plain"}, []string{"blob", "3", "c2VjcmV0"}, []string{"end", "3"},
		[]string{"nop"}, []string{"sync", "999", "2"})
	// Between frames: the pointer gets a sync of its own.
	r.input(encodeInstruction("mouse", "10", "20", "0"))
	// Mid-frame: the pointer waits for guacd's sync. A button change is
	// recorded at once.
	batch([]string{"rect", "0", "0", "0", "10", "10"})
	r.input([]byte(string(encodeInstruction("key", "65", "1")) + string(encodeInstruction("mouse", "30", "40", "1"))))
	batch([]string{"cfill", "14", "0", "0", "0", "0", "255"}, []string{"sync", "1000"})
	// Stream 3 ended above, so its index is a picture again.
	batch([]string{"img", "3", "14", "0", "image/png", "0", "0"}, []string{"blob", "3", "BBBB"}, []string{"end", "3"},
		[]string{"blob", "2", "TU9SRQ=="}, []string{"size", "0", "1280", "720"}, []string{"sync", "5"})
	r.close()
	<-r.done

	insts := parseRecording(t, gunzipFile(t, r.full))
	var ops []string
	var syncs []int64
	for _, in := range insts {
		ops = append(ops, in[0])
		if in[0] == "sync" {
			ts, _ := strconv.ParseInt(in[1], 10, 64)
			syncs = append(syncs, ts)
		}
	}
	want := []string{"size", "img", "blob", "end", "sync", "mouse", "sync", "rect", "mouse", "cfill", "sync",
		"img", "blob", "end", "size", "sync"}
	if !reflect.DeepEqual(ops, want) {
		t.Fatalf("recorded %v\nwant     %v", ops, want)
	}
	if insts[4][2] != "2" {
		t.Errorf("sync lost its frame count: %v", insts[4])
	}
	if !reflect.DeepEqual(insts[5], []string{"mouse", "10", "20", "0"}) || !reflect.DeepEqual(insts[8], []string{"mouse", "30", "40", "1"}) {
		t.Errorf("pointer recorded as %v, %v", insts[5], insts[8])
	}
	if !sort.SliceIsSorted(syncs, func(i, j int) bool { return syncs[i] < syncs[j] }) || syncs[0] < r.ms0 {
		t.Errorf("sync timestamps %v not restamped on the recording clock (from %d)", syncs, r.ms0)
	}
	for _, in := range insts {
		if in[0] == "blob" && in[2] != "AAAA" && in[2] != "BBBB" {
			t.Errorf("kept a non-picture blob %v", in)
		}
	}

	m := readSidecar(r.full + ".json")
	if m == nil || m.Ended == nil || m.Width != 1280 || m.Height != 768 || m.Client != "1.2.3.4" ||
		m.Session != "0123456789abcdef" || !m.Started.Equal(started) || m.Error != "" {
		t.Fatalf("sidecar %+v", m)
	}
	if fi, err := os.Stat(r.full); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("recording mode %v, %v", fi.Mode(), err)
	}
	if entries, _ := s.list(); len(entries) != 1 || entries[0].Active {
		t.Fatalf("after close: %+v", entries)
	}
}

func TestRecordingQueueFull(t *testing.T) {
	s := testRecordings(t, nil)
	r := &recording{store: s, rel: "x.guac.gz", t0: time.Now(), ch: make(chan []byte, 1),
		done: make(chan struct{}), streams: map[string]bool{}}
	one := func() {
		r.output([][]string{{"rect", "0", "0", "0", "1", "1"}}, [][]byte{encodeInstruction("rect", "0", "0", "0", "1", "1")})
	}
	one()
	if r.closed {
		t.Fatal("closed with room in the queue")
	}
	one() // nobody drains: the recording gives up instead of blocking
	if !r.closed || !strings.Contains(r.meta.Error, "could not keep up") {
		t.Fatalf("closed=%v error=%q", r.closed, r.meta.Error)
	}
	one()
	r.input(encodeInstruction("mouse", "1", "1", "0"))
	r.close()
}

func TestRecordingResolve(t *testing.T) {
	s := testRecordings(t, nil)
	write := func(rel string) {
		p := filepath.Join(s.dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("4.sync,1.1;"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("team1/sub/a.guac")
	write("b.guac.gz")
	write(".hidden/c.guac")
	write("notes.txt")
	os.Symlink(filepath.Join(s.dir, "b.guac.gz"), filepath.Join(s.dir, "link.guac"))
	os.Symlink(filepath.Join(s.dir, "team1"), filepath.Join(s.dir, "linkdir"))
	os.MkdirAll(filepath.Join(s.dir, "dir.guac"), 0o700)

	for _, ok := range []string{"team1/sub/a.guac", "b.guac.gz"} {
		if _, full, err := s.resolve(ok); err != nil || full != filepath.Join(s.dir, filepath.FromSlash(ok)) {
			t.Errorf("resolve(%q) = %q, %v", ok, full, err)
		}
	}
	for _, bad := range []string{"", "/b.guac.gz", "../b.guac.gz", "team1/../b.guac.gz", "team1//sub/a.guac",
		"./b.guac.gz", ".hidden/c.guac", "notes.txt", "link.guac", "linkdir/sub/a.guac", `team1\sub\a.guac`,
		"team1/sub", "dir.guac", "b.guac.gz/", "b.guac.gz\x00"} {
		if _, _, err := s.resolve(bad); err == nil {
			t.Errorf("resolve(%q) accepted", bad)
		}
	}
	if _, _, err := s.resolve("missing.guac"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("resolve(missing) = %v", err)
	}

	entries, usage := s.list()
	var paths []string
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	sort.Strings(paths)
	if !reflect.DeepEqual(paths, []string{"b.guac.gz", "team1/sub/a.guac"}) || usage != 2*int64(len("4.sync,1.1;")) {
		t.Fatalf("list = %v, usage %d", paths, usage)
	}
}

func TestRecordingRotate(t *testing.T) {
	dir := t.TempDir()
	s, err := newRecordingStore(recordingConfig{Dir: dir, MaxBytes: 2500})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	write := func(rel string, size int, age time.Duration) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, bytes.Repeat([]byte{'x'}, size), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(p, now.Add(-age), now.Add(-age))
	}
	write("active.guac.gz", 1000, 4*time.Hour) // oldest, but still recording
	write("old.guac", 1000, 3*time.Hour)
	write("mid.guac.gz", 1000, 2*time.Hour)
	write("mid.guac.gz.json", 10, 2*time.Hour)
	write("team1/new.guac", 1000, time.Hour)
	write("keep.txt", 5000, 5*time.Hour) // not a recording: not counted, not deleted
	s.active["active.guac.gz"] = &recording{}

	s.rotate()
	for rel, want := range map[string]bool{
		"active.guac.gz": true, "old.guac": false, "mid.guac.gz": false, "mid.guac.gz.json": false,
		"team1/new.guac": true, "keep.txt": true,
	} {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel)))
		if got := err == nil; got != want {
			t.Errorf("%s exists = %v, want %v", rel, got, want)
		}
	}
	if _, usage := s.scan(false); usage != 2000 {
		t.Errorf("usage after rotation = %d", usage)
	}

	// Without a limit nothing is deleted.
	s.maxBytes = 0
	write("big.guac", 1<<20, 10*time.Hour)
	s.rotate()
	if _, err := os.Stat(filepath.Join(dir, "big.guac")); err != nil {
		t.Errorf("rotated without a limit: %v", err)
	}
}

func TestRecordingAdmin(t *testing.T) {
	secret := []byte(testSecret)
	g := newFakeGuacd(t)
	recs := testRecordings(t, nil)
	srv := httptestServer(t, newMux(fstest.MapFS{}, time.Now(), secret, g.ln.Addr().String(), recs))
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	res, _ := adminLogin(t, srv, mintAdminLogin(secret, time.Now().Add(10*time.Second)))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", res.StatusCode)
	}
	cookie := res.Cookies()[0]
	do := func(method, path, csrf string, body io.Reader, ctype string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, body)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set(csrfHeader, csrf)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	var sess struct {
		Sessions  []map[string]any
		CSRF      string
		Recording recordingSettings
	}
	getSessions := func() {
		t.Helper()
		_, b := do("GET", "/admin/sessions", "", nil, "")
		sess.Sessions = nil
		if err := json.Unmarshal(b, &sess); err != nil {
			t.Fatalf("sessions: %s", b)
		}
	}
	getSessions()
	if sess.Recording.Enabled || sess.Recording.Mode != recordingDefault {
		t.Fatalf("recording on by default: %+v", sess.Recording)
	}

	// Turning recording on takes the csrf token.
	setMode := func(csrf, mode string) int {
		res, _ := do("PUT", "/admin/recordings/settings", csrf, strings.NewReader(`{"mode":"`+mode+`"}`), "application/json")
		return res.StatusCode
	}
	if code := setMode("", recordingOn); code != http.StatusForbidden {
		t.Fatalf("settings without csrf = %d", code)
	}
	if code := setMode(sess.CSRF, "sometimes"); code != http.StatusBadRequest {
		t.Fatalf("bad mode = %d", code)
	}
	if code := setMode(sess.CSRF, recordingOn); code != http.StatusOK {
		t.Fatalf("settings = %d", code)
	}

	// A session now gets recorded, pointer included.
	meta := metaMap{{"name", "Alice"}, {"id", "u123"}}
	tok := signToken(TokenPayload{Protocol: "vnc", Title: "Lab 1", Meta: meta,
		Parameters: map[string]string{"hostname": "10.0.0.5", "port": "5900", "username": "alice", "password": "hunter2"}}, secret)
	owner, _, err := websocket.DefaultDialer.Dial(wsURL+"/websocket-tunnel?token="+tok, nil)
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, owner, "sync")
	gc := g.conn(t, 0)
	gc.conn.Write([]byte(string(encodeInstruction("size", "0", "800", "600")) + string(encodeInstruction("sync", "2"))))
	readUntil(t, owner, "size")
	owner.WriteMessage(websocket.TextMessage, encodeInstruction("mouse", "5", "6", "0"))
	select { // the mouse reached guacd, so it was recorded too
	case <-gc.insts:
	case <-time.After(5 * time.Second):
		t.Fatal("mouse never reached guacd")
	}
	getSessions()
	if len(sess.Sessions) != 1 || sess.Sessions[0]["recording"] == nil || !sess.Recording.Enabled {
		t.Fatalf("session not marked as recorded: %+v", sess)
	}
	rel := sess.Sessions[0]["recording"].(string)
	if got := sess.Sessions[0]["meta"]; !reflect.DeepEqual(got, map[string]any{"name": "Alice", "id": "u123"}) {
		t.Fatalf("session meta = %#v", got)
	}
	owner.Close()

	// A recording made elsewhere, in a subfolder.
	os.MkdirAll(filepath.Join(recs.dir, "team1"), 0o700)
	foreign := "4.size,1.0,3.640,3.480;4.sync,4.1000;"
	os.WriteFile(filepath.Join(recs.dir, "team1", "old.guac"), []byte(foreign), 0o600)

	type listing struct {
		Recordings []recordingEntry
		Usage      int64
		Settings   recordingSettings
	}
	var list listing
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, b := do("GET", "/admin/recordings", "", nil, "")
		list = listing{} // Unmarshal would keep fields that a later reply omits
		if err := json.Unmarshal(b, &list); err != nil {
			t.Fatalf("recordings: %s", b)
		}
		if len(list.Recordings) == 2 && !list.Recordings[0].Active && !list.Recordings[1].Active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording never finished: %s", b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	byPath := map[string]recordingEntry{}
	for _, e := range list.Recordings {
		byPath[e.Path] = e
	}
	mine, theirs := byPath[rel], byPath["team1/old.guac"]
	if mine.Meta == nil || mine.Meta.Protocol != "vnc" || mine.Meta.Title != "Lab 1" || mine.Meta.Client != "127.0.0.1" ||
		mine.Meta.Ended == nil || mine.Meta.Width != 800 || theirs.Meta != nil || theirs.Size != int64(len(foreign)) {
		t.Fatalf("recordings %+v", list.Recordings)
	}
	if !list.Settings.Enabled || list.Usage < mine.Size+theirs.Size {
		t.Fatalf("settings %+v usage %d", list.Settings, list.Usage)
	}
	// The token's meta is kept with the recording, in the token's order.
	if !reflect.DeepEqual(mine.Meta.Meta, meta) {
		t.Fatalf("recording meta = %#v", mine.Meta.Meta)
	}
	if b, err := os.ReadFile(filepath.Join(recs.dir, filepath.FromSlash(rel)) + ".json"); err != nil ||
		!strings.Contains(string(b), "\"meta\": {\n    \"name\": \"Alice\",\n    \"id\": \"u123\"\n  }") {
		t.Fatalf("sidecar = %s, %v", b, err)
	}

	// Download: as stored, and as plain .guac.
	file := func(rel, extra string) (*http.Response, []byte) {
		return do("GET", "/admin/recordings/file?path="+url.QueryEscape(rel)+extra, "", nil, "")
	}
	res, raw := file(rel, "")
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/gzip" || !bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		t.Fatalf("raw download = %d %s", res.StatusCode, res.Header)
	}
	res, plain := file(rel, "&format=guac&download=1")
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Disposition"), "attachment") ||
		!strings.Contains(res.Header.Get("Content-Disposition"), strings.TrimSuffix(rel, ".gz")) {
		t.Fatalf("plain download = %d %s", res.StatusCode, res.Header)
	}
	text := string(plain)
	for _, want := range []string{"4.size,1.0,3.800,3.600;", "5.mouse,1.5,1.6,1.0;"} {
		if !strings.Contains(text, want) {
			t.Errorf("recording lacks %q: %q", want, text)
		}
	}
	for _, leak := range []string{"ready", "$conn", "hunter2"} {
		if strings.Contains(text, leak) {
			t.Errorf("recording leaks %q: %q", leak, text)
		}
	}
	// To a player, a finished recording goes out as stored, for the browser
	// to inflate.
	req, _ := http.NewRequest("GET", srv.URL+"/admin/recordings/file?format=guac&path="+url.QueryEscape(rel), nil)
	req.AddCookie(cookie)
	req.Header.Set("Accept-Encoding", "gzip")
	if res, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	} else {
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(b, raw) ||
			res.Header.Get("X-Guacweb-Length") != strconv.Itoa(len(text)) {
			t.Fatalf("player fetch: %d %v, %d bytes", res.StatusCode, res.Header, len(b))
		}
	}
	if res, b := file("team1/old.guac", "&format=guac"); res.StatusCode != http.StatusOK || string(b) != foreign {
		t.Fatalf("foreign download = %d %q", res.StatusCode, b)
	}
	for p, want := range map[string]int{"../etc/passwd": 400, "team1/missing.guac": 404, ".guacweb-recording.json": 400} {
		if res, _ := file(p, ""); res.StatusCode != want {
			t.Errorf("file(%q) = %d, want %d", p, res.StatusCode, want)
		}
	}

	// Several at once, as a zip of plain .guac files.
	form := url.Values{"csrf": {sess.CSRF}, "path": {rel, "team1/old.guac", rel}}
	res, zipped := do("POST", "/admin/recordings/download", "", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("zip = %d %s", res.StatusCode, zipped)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		got[f.Name] = string(b)
	}
	if len(got) != 2 || got[strings.TrimSuffix(rel, ".gz")] != text || got["team1/old.guac"] != foreign {
		t.Fatalf("zip has %v", reflect.ValueOf(got).MapKeys())
	}
	form.Set("csrf", "nope")
	if res, _ := do("POST", "/admin/recordings/download", "", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("zip without csrf = %d", res.StatusCode)
	}

	// Delete takes the csrf token; a bad path fails alone.
	del := func(csrf string, paths ...string) (int, map[string]any) {
		b, _ := json.Marshal(map[string]any{"paths": paths})
		res, body := do("POST", "/admin/recordings/delete", csrf, bytes.NewReader(b), "application/json")
		var out map[string]any
		json.Unmarshal(body, &out)
		return res.StatusCode, out
	}
	if code, _ := del("", rel); code != http.StatusForbidden {
		t.Fatalf("delete without csrf = %d", code)
	}
	code, out := del(sess.CSRF, rel, "team1/old.guac", "../x.guac")
	if code != http.StatusOK || len(out["deleted"].([]any)) != 2 || out["failed"].(map[string]any)["../x.guac"] == nil {
		t.Fatalf("delete = %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(recs.dir, filepath.FromSlash(rel)) + ".json"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("sidecar left behind: %v", err)
	}
	if _, b := do("GET", "/admin/recordings", "", nil, ""); !strings.Contains(string(b), `"recordings":[]`) {
		t.Fatalf("after delete: %s", b)
	}

	// Signed out, none of it.
	cookie = nil
	for _, c := range []struct{ method, path string }{
		{"GET", "/admin/recordings"}, {"GET", "/admin/recordings/file?path=x.guac"},
		{"PUT", "/admin/recordings/settings"}, {"POST", "/admin/recordings/delete"}, {"POST", "/admin/recordings/download"},
	} {
		if res, _ := do(c.method, c.path, sess.CSRF, strings.NewReader("{}"), "application/json"); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s signed out = %d", c.method, c.path, res.StatusCode)
		}
	}
}

func TestRecordingActiveNotDeleted(t *testing.T) {
	recs := testRecordings(t, boolPtr(true))
	r := recs.start(recordingMeta{Session: "abcdef0123", Protocol: "ssh", Started: time.Now()})
	if r == nil {
		t.Fatal("not recording")
	}
	if err := recs.remove(r.rel); !errors.Is(err, errRecordingActive) {
		t.Fatalf("remove(active) = %v", err)
	}
	entries, _ := recs.list()
	if len(entries) != 1 || !entries[0].Active || entries[0].Meta == nil || entries[0].Meta.Session != "abcdef0123" {
		t.Fatalf("list = %+v", entries)
	}
	r.close()
	<-r.done
	if err := recs.remove(r.rel); err != nil {
		t.Fatalf("remove after close = %v", err)
	}
}

func TestRecordingOffRecordsNothing(t *testing.T) {
	recs := testRecordings(t, boolPtr(false))
	if r := recs.start(recordingMeta{Session: "x", Started: time.Now()}); r != nil {
		t.Fatal("recorded while off")
	}
	var nilStore *recordingStore
	if nilStore.start(recordingMeta{}) != nil {
		t.Fatal("nil store recorded")
	}
}
