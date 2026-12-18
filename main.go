package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // so TZ works in the scratch image: recordings are named in local time
	"unicode/utf16"

	"github.com/gorilla/websocket"
)

//go:embed static
var staticFS embed.FS

type TokenPayload struct {
	Protocol   string            `json:"protocol"`
	Parameters map[string]string `json:"parameters"`
	Title      string            `json:"title,omitempty"`
	// Meta labels the session for admins, e.g. {"id": "u123", "name":
	// "Alice"}. guacweb gives no key a meaning; only /admin shows them.
	Meta metaMap `json:"meta,omitempty"`
	// Share says how tunnels to the same target share it: "separate" (the
	// default), "single-operator", "multi-operator" or "exclusive". See
	// share.go.
	Share string `json:"share,omitempty"`
	Exp   int64  `json:"exp,omitempty"`
}

// metaMap is a JSON object of strings that keeps its keys in the order the
// JSON gives them, so labels show in the order their token lists them.
type metaMap []metaPair

type metaPair struct{ Key, Value string }

func (m *metaMap) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t == nil {
		*m = nil
		return nil
	}
	if t != json.Delim('{') {
		return errors.New("meta: want an object of strings")
	}
	var out metaMap
	at := map[string]int{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		var v string
		if err := dec.Decode(&v); err != nil {
			return fmt.Errorf("meta %q: want a string", k)
		}
		if i, dup := at[k]; dup {
			out[i].Value = v // the last one wins, as in a map
			continue
		}
		at[k] = len(out)
		out = append(out, metaPair{k, v})
	}
	*m = out
	return nil
}

func (m metaMap) MarshalJSON() ([]byte, error) {
	b := []byte{'{'}
	for i, p := range m {
		if i > 0 {
			b = append(b, ',')
		}
		k, _ := json.Marshal(p.Key)
		v, _ := json.Marshal(p.Value)
		b = append(append(append(b, k...), ':'), v...)
	}
	return append(b, '}'), nil
}

// set returns m with key set to value, in place if key is already there.
func (m metaMap) set(key, value string) metaMap {
	for i := range m {
		if m[i].Key == key {
			m[i].Value = value
			return m
		}
	}
	return append(m, metaPair{key, value})
}

// Guacamole protocol status codes (subset). See guacamole/protocol.h upstream.
const (
	guacStatusUnsupported      = 0x0100
	guacStatusServerError      = 0x0200
	guacStatusUpstreamTimeout  = 0x0202
	guacStatusUpstreamError    = 0x0203
	guacStatusResourceConflict = 0x0205
	guacStatusUpstreamNotFound = 0x0207
	guacStatusUpstreamUnavail  = 0x0208
	guacStatusSessionConflict  = 0x0209
	guacStatusSessionClosed    = 0x020B
	guacStatusClientForbidden  = 0x0303
)

func decodeBase64URL(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func verifyToken(tok string, secret []byte) (*TokenPayload, error) {
	raw, err := decodeBase64URL(tok)
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}
	if len(raw) <= sha256.Size {
		return nil, errors.New("token too short")
	}
	payload := raw[:len(raw)-sha256.Size]
	sig := raw[len(raw)-sha256.Size:]
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return nil, errors.New("bad signature")
	}
	var p TokenPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if p.Exp != 0 && time.Now().Unix() > p.Exp {
		return nil, errors.New("token expired")
	}
	if p.Protocol == "" {
		return nil, errors.New("missing protocol")
	}
	// A mode this guacweb does not know could promise what it does not
	// keep, such as a seat nobody else may take.
	if !validShare(p.Share) {
		return nil, fmt.Errorf("unknown share %q", p.Share)
	}
	return &p, nil
}

func signToken(p TokenPayload, secret []byte) string {
	payload, _ := json.Marshal(p)
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	out := append(payload, mac.Sum(nil)...)
	return base64.RawURLEncoding.EncodeToString(out)
}

// Guacamole protocol length is the number of UTF-16 code units in the value.
func instLen(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func encodeInstruction(parts ...string) []byte {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(instLen(p)))
		b.WriteByte('.')
		b.WriteString(p)
	}
	b.WriteByte(';')
	return []byte(b.String())
}

func readInstruction(r *bufio.Reader) ([]string, error) {
	var parts []string
	for {
		var lenBuf strings.Builder
		for {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			if b == '.' {
				break
			}
			lenBuf.WriteByte(b)
		}
		n, err := strconv.Atoi(lenBuf.String())
		if err != nil {
			return nil, fmt.Errorf("bad length %q: %w", lenBuf.String(), err)
		}
		var sb strings.Builder
		units := 0
		for units < n {
			rn, _, err := r.ReadRune()
			if err != nil {
				return nil, err
			}
			sb.WriteRune(rn)
			if rn > 0xFFFF {
				units += 2
			} else {
				units++
			}
		}
		parts = append(parts, sb.String())
		sep, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if sep == ';' {
			return parts, nil
		}
		if sep != ',' {
			return nil, fmt.Errorf("expected , or ;, got %q", sep)
		}
	}
}

type clientInfo struct {
	Width    string
	Height   string
	DPI      string
	Audio    []string
	Video    []string
	Image    []string
	Timezone string
	// ColorScheme, if set, replaces the token's color-scheme: the session
	// page sends the terminal colors its user picked, so the session starts
	// with them. guacd lets the session's owner change them at any time.
	ColorScheme string
}

// maxColorScheme caps a color-scheme from the session page. A full 16-color
// scheme is about 420 bytes, and guacd takes an instruction of at most 8 KiB,
// the whole of `connect` included.
const maxColorScheme = 1024

func handshake(rw *bufio.ReadWriter, p *TokenPayload, ci clientInfo) error {
	write := func(parts ...string) error {
		_, err := rw.Write(encodeInstruction(parts...))
		return err
	}
	if err := write("select", p.Protocol); err != nil {
		return err
	}
	if err := rw.Flush(); err != nil {
		return err
	}
	args, err := readInstruction(rw.Reader)
	if err != nil {
		return fmt.Errorf("read args: %w", err)
	}
	if len(args) < 2 || args[0] != "args" {
		return fmt.Errorf("unexpected response from guacd: %v", args)
	}
	// `connect` must mirror every value in the args response, including the
	// protocol version at args[1]. The reference Java client treats the version
	// string as a regular arg slot and supplies an empty value for it; matching
	// that convention is what guacd validates as "expected number of arguments".
	paramNames := args[1:]

	width, height, dpi := ci.Width, ci.Height, ci.DPI
	if width == "" {
		width = "1024"
	}
	if height == "" {
		height = "768"
	}
	if dpi == "" {
		dpi = "96"
	}

	if err := write("size", width, height, dpi); err != nil {
		return err
	}
	if err := write(append([]string{"audio"}, ci.Audio...)...); err != nil {
		return err
	}
	if err := write(append([]string{"video"}, ci.Video...)...); err != nil {
		return err
	}
	if err := write(append([]string{"image"}, ci.Image...)...); err != nil {
		return err
	}
	if ci.Timezone != "" {
		if err := write("timezone", ci.Timezone); err != nil {
			return err
		}
	}

	connect := append([]string{"connect"}, make([]string, len(paramNames))...)
	for i, name := range paramNames {
		connect[i+1] = p.Parameters[name]
		if name == "color-scheme" && ci.ColorScheme != "" {
			connect[i+1] = ci.ColorScheme
		}
	}
	if err := write(connect...); err != nil {
		return err
	}
	return rw.Flush()
}

var upgrader = websocket.Upgrader{
	Subprotocols:    []string{"guacamole"},
	ReadBufferSize:  64 * 1024,
	WriteBufferSize: 64 * 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func clientInfoFromQuery(q url.Values) clientInfo {
	return clientInfo{
		Width:    q.Get("width"),
		Height:   q.Get("height"),
		DPI:      q.Get("dpi"),
		Audio:    q["audio"],
		Video:    q["video"],
		Image:    q["image"],
		Timezone: q.Get("timezone"),
	}
}

func tunnelHandler(secret []byte, guacdAddr string, reg *sessionRegistry, recs *recordingStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		tok := q.Get("token")
		if tok == "" {
			http.Error(w, "missing token", http.StatusUnauthorized)
			return
		}
		payload, err := verifyToken(tok, secret)
		if err != nil {
			http.Error(w, "invalid token: "+err.Error(), http.StatusUnauthorized)
			return
		}
		client := r.RemoteAddr
		if h, _, err := net.SplitHostPort(client); err == nil {
			client = h
		}
		ci := clientInfoFromQuery(q)
		// The page may only pick what guacd would let it change during the
		// session anyway, which a read-only session cannot.
		if v := q.Get("color-scheme"); len(v) <= maxColorScheme && !tokenReadOnly(payload) {
			ci.ColorScheme = v
		}
		// Upgrade the WebSocket BEFORE anything can fail, so that the page
		// hears why as a Guacamole "error" instruction, which guac.onerror
		// can render with a code and a message. An HTTP error from a failed
		// upgrade collapses into a generic WebSocket close on the browser
		// side and is invisible to the user.
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		t := newTunnel(ws)
		defer t.close()
		a := reg.admit(payload, ci, client, validTab(q.Get("tab")))
		switch {
		case a.err != nil:
			log.Printf("tunnel turned away (%s from %s): %s", payload.Protocol, client, a.err.msg)
			t.sayError(a.err)
		case a.s != nil:
			serveParticipant(t, guacdAddr, recs, a, payload, ci)
		default:
			defer reg.releaseSeparate(a.key)
			serveOwner(t, guacdAddr, reg, recs, payload, ci, client)
		}
	}
}

// serveOwner runs a tunnel with a guacd connection of its own: listed for
// admins, and recorded if recording is on, from when guacd says it is up
// until the tunnel closes.
func serveOwner(t *tunnel, guacdAddr string, reg *sessionRegistry, recs *recordingStore, p *TokenPayload, ci clientInfo, client string) {
	echo := &pointerEcho{}
	onReady := func(guacdID string) (func(), *recording) {
		started := time.Now()
		s := &liveSession{
			Protocol: p.Protocol,
			Title:    p.Title,
			Hostname: p.Parameters["hostname"],
			Port:     p.Parameters["port"],
			Username: p.Parameters["username"],
			Meta:     p.Meta,
			Client:   client,
			Started:  started.UTC(),
			Share:    shareSeparate,
			guacdID:  guacdID,
			echo:     echo,
		}
		id := reg.add(s)
		rec := recs.start(recordingMeta{
			Session:  id,
			Protocol: s.Protocol,
			Title:    s.Title,
			Hostname: s.Hostname,
			Port:     s.Port,
			Username: s.Username,
			Meta:     s.Meta,
			Client:   client,
			Started:  started,
		})
		if rec != nil {
			reg.setRecording(id, rec.rel)
		}
		return func() {
			if rec != nil {
				rec.close()
			}
			reg.remove(id)
		}, rec
	}
	t.bridge(guacdAddr, p, ci, tunnelOptions{label: p.Protocol, onReady: onReady, echo: echo,
		dropMeta: terminalProtocol(p.Protocol)})
}

type tunnelOptions struct {
	// label names the tunnel in logs.
	label string
	// dropMeta keeps the page's Meta key events from guacd: a terminal's
	// (see metaKey).
	dropMeta bool
	// onReady, if set, is called once with guacd's connection ID when guacd
	// sends `ready`. The returned func, if any, runs when the tunnel closes.
	// If it returns a recording, the rest of the session is recorded to it.
	onReady func(guacdID string) (cleanup func(), rec *recording)
	// readOnly drops every browser→guacd instruction except the bookkeeping a
	// passive viewer needs (see viewerOpcodes). guacd already ignores input
	// from a read-only user; this keeps it from ever reaching guacd.
	readOnly bool
	// input, if set, takes each browser frame in place of the tunnel, and
	// sends on to guacd what it lets through. An error closes the tunnel.
	input func([]byte) error
	// opened, if set, is called once the handshake is done, before any
	// instruction goes either way.
	opened func(*tunnel)
	// release, if set, is called as the tunnel closes, while guacd still
	// listens.
	release func()
	// echo, if set, drops the pointer moves of an admin in control from
	// what the page is shown.
	echo *pointerEcho
	// stop, if non-nil, closes the tunnel when it is closed, after telling
	// the page stopErr(), if that is set and not nil.
	stop    <-chan struct{}
	stopErr func() *guacError
	// lastWords, if set, says what to tell the page when guacd closes the
	// connection without a word.
	lastWords func() *guacError
}

// guacdWriteWait bounds one write to guacd.
const guacdWriteWait = 15 * time.Second

// pageWriteWait bounds one write to a page. A page that stops reading, as a
// frozen tab, a sleeping computer or a lost network does, ends its tunnel
// instead of keeping it, and its part in guacd's connection, open. A var for
// the tests: each tunnel keeps the value it opened with.
var pageWriteWait = 15 * time.Second

// hiddenConnectionID stands in for guacd's connection ID in what pages are
// sent. Anyone who can reach guacd can join a connection by its ID,
// read-write, so the real one never leaves the server.
const hiddenConnectionID = "$guacweb"

// tunnel is one page's WebSocket, and its connection to guacd once bridge
// opens one.
type tunnel struct {
	ws        *websocket.Conn
	wmu       sync.Mutex
	writeWait time.Duration // pageWriteWait as the tunnel opened
	done      chan struct{} // closed when the tunnel closes
	once      sync.Once
	said      atomic.Bool // the page was sent an error or disconnect

	gmu   sync.Mutex
	guacd net.Conn
}

func newTunnel(ws *websocket.Conn) *tunnel {
	return &tunnel{ws: ws, writeWait: pageWriteWait, done: make(chan struct{})}
}

// toBrowser sends one frame of instructions to the page.
func (t *tunnel) toBrowser(b []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.ws.SetWriteDeadline(time.Now().Add(t.writeWait))
	return t.ws.WriteMessage(websocket.TextMessage, b)
}

// sayError tells the page why the tunnel ends, unless it has been told.
func (t *tunnel) sayError(e *guacError) {
	if e == nil || t.said.Swap(true) {
		return
	}
	_ = t.toBrowser(e.instruction())
}

// toGuacd sends instructions to guacd.
func (t *tunnel) toGuacd(b []byte) error {
	t.gmu.Lock()
	defer t.gmu.Unlock()
	if t.guacd == nil {
		return net.ErrClosed
	}
	t.guacd.SetWriteDeadline(time.Now().Add(guacdWriteWait))
	_, err := t.guacd.Write(b)
	return err
}

func (t *tunnel) close() {
	t.once.Do(func() {
		close(t.done)
		t.ws.Close()
	})
}

// serveTunnel upgrades the request to a WebSocket and bridges it to guacd.
func serveTunnel(w http.ResponseWriter, r *http.Request, guacdAddr string, p *TokenPayload, ci clientInfo, opt tunnelOptions) {
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	t := newTunnel(ws)
	defer t.close()
	t.bridge(guacdAddr, p, ci, opt)
}

// bridge runs the guacd handshake for p and carries Guacamole instructions
// both ways until either side closes, or opt.stop does.
func (t *tunnel) bridge(guacdAddr string, p *TokenPayload, ci clientInfo, opt tunnelOptions) {
	guacd, err := net.DialTimeout("tcp", guacdAddr, 10*time.Second)
	if err != nil {
		log.Printf("guacd dial (%s): %v", guacdAddr, err)
		t.sayError(&guacError{"Cannot reach guacd at " + guacdAddr + ": " + err.Error(), guacStatusUpstreamNotFound})
		return
	}
	t.gmu.Lock()
	t.guacd = guacd
	t.gmu.Unlock()
	var closeOnce sync.Once
	closeAll := func() {
		t.close()
		closeOnce.Do(func() {
			if opt.release != nil {
				opt.release()
			}
			guacd.Close()
		})
	}
	defer closeAll()

	grw := bufio.NewReadWriter(bufio.NewReaderSize(guacd, 64*1024), bufio.NewWriterSize(guacd, 64*1024))
	if err := handshake(grw, p, ci); err != nil {
		log.Printf("handshake failed (%s): %v", opt.label, err)
		t.sayError(&guacError{"guacd handshake failed: " + err.Error(), guacStatusUpstreamError})
		return
	}
	if opt.opened != nil {
		opt.opened(t)
	}

	// The owner's input goroutine reads the recording, which the output
	// goroutine sets when guacd is ready.
	var recPtr atomic.Pointer[recording]

	if opt.stop != nil {
		go func() {
			select {
			case <-opt.stop:
				if opt.stopErr != nil {
					t.sayError(opt.stopErr())
				}
				closeAll()
			case <-t.done:
			}
		}()
	}

	// guacd -> ws: read one instruction, then opportunistically pull every
	// instruction that's already sitting in the bufio.Reader and pack them
	// into a single WebSocket text frame. Mirrors wwt/guac's batching to
	// keep frame overhead down without adding latency.
	go func() {
		defer closeAll()
		// onReady's cleanup runs here, not in the handler, so it can't race
		// with the registration below.
		var cleanup func()
		defer func() {
			if cleanup != nil {
				cleanup()
			}
		}()
		readySeen := false
		var rec *recording
		const maxBatch = 32 * 1024
		buf := bytes.NewBuffer(make([]byte, 0, maxBatch))
		// The batch's instructions, for the recording: parsed, and encoded
		// exactly as sent, so recording re-encodes nothing.
		var recInsts [][]string
		var recEncs [][]byte
		// ended: guacd sent this user its error or disconnect, its last
		// words. guacd keeps its end of the socket open until the user next
		// writes, so the tunnel ends here, once they are passed on, rather
		// than when the socket closes. Otherwise a page that writes nothing
		// more, a frozen tab say, would keep its tunnel, and an owner's
		// session in the admin's list, open after guacd let it go, while an
		// admin watching kept guacd's connection up for nobody: taking
		// control, which leaves and joins again, would find it gone.
		ended := false
		record := func(inst []string, enc []byte) {
			if rec != nil {
				recInsts = append(recInsts, inst)
				recEncs = append(recEncs, enc)
			}
		}
		add := func(inst []string) {
			switch inst[0] {
			case "ready":
				if !readySeen && len(inst) >= 2 {
					readySeen = true
					if opt.onReady != nil {
						cleanup, rec = opt.onReady(inst[1])
						if rec != nil {
							recPtr.Store(rec)
						}
					}
				}
				inst = []string{"ready", hiddenConnectionID}
			case "msg":
				// guacd's word to an owner on who joins and leaves.
				return
			case "error", "disconnect":
				t.said.Store(true)
				ended = true
			case "mouse":
				if len(inst) >= 3 && opt.echo.matches(inst[1], inst[2]) {
					record(inst, encodeInstruction(inst...))
					return
				}
			}
			enc := encodeInstruction(inst...)
			buf.Write(enc)
			record(inst, enc)
		}
		send := func() error {
			if len(recInsts) > 0 {
				rec.output(recInsts, recEncs)
				clear(recInsts)
				clear(recEncs)
				recInsts, recEncs = recInsts[:0], recEncs[:0]
			}
			if buf.Len() == 0 {
				return nil
			}
			err := t.toBrowser(buf.Bytes())
			buf.Reset()
			return err
		}
		// guacd closed the connection: the page hears why, if it has not.
		hangUp := func() {
			select {
			case <-t.done:
			default:
				if opt.lastWords != nil && !t.said.Load() {
					t.sayError(opt.lastWords())
				}
			}
		}
		for {
			inst, err := readInstruction(grw.Reader)
			if err != nil {
				hangUp()
				return
			}
			add(inst)
			for grw.Reader.Buffered() > 0 && buf.Len() < maxBatch {
				inst, err := readInstruction(grw.Reader)
				if err != nil {
					_ = send()
					hangUp()
					return
				}
				add(inst)
			}
			if err := send(); err != nil || ended {
				return
			}
		}
	}()

	// ws -> guacd: forward each text frame's payload directly
	go func() {
		defer closeAll()
		for {
			_, data, err := t.ws.ReadMessage()
			if err != nil {
				return
			}
			if opt.input != nil {
				if opt.input(data) != nil {
					return
				}
				continue
			}
			if opt.readOnly {
				if data, err = filterViewerInput(data); err != nil {
					return
				}
				if len(data) == 0 {
					continue
				}
			}
			if opt.dropMeta {
				if data = dropMetaKeys(data); len(data) == 0 {
					continue
				}
			}
			if rec := recPtr.Load(); rec != nil {
				rec.input(data)
			}
			if t.toGuacd(data) != nil {
				return
			}
		}
	}()

	<-t.done
	log.Printf("tunnel closed (%s)", opt.label)
}

// viewerOpcodes are the only browser→guacd instructions forwarded for a
// read-only viewer: protocol bookkeeping, never input. "" is the tunnel's
// internal ping, which the owner tunnel forwards as well.
var viewerOpcodes = map[string]bool{
	"":           true,
	"sync":       true,
	"ack":        true,
	"nop":        true,
	"disconnect": true,
}

// filterViewerInput returns the instructions in one WebSocket frame that a
// read-only viewer may send, re-encoded. A malformed frame is an error.
func filterViewerInput(data []byte) ([]byte, error) {
	r := bufio.NewReader(bytes.NewReader(data))
	var out []byte
	for {
		if _, err := r.Peek(1); err == io.EOF {
			return out, nil
		}
		inst, err := readInstruction(r)
		if err != nil {
			return nil, err
		}
		if viewerOpcodes[inst[0]] {
			out = append(out, encodeInstruction(inst...)...)
		}
	}
}

// binaryModtime returns the mtime of the running executable, or process start
// time as a fallback. embed.FS strips file modtimes, so we use this single
// build-stamp for all embedded assets — every new build invalidates browser
// caches; an unchanged build serves 304 Not Modified.
func binaryModtime() time.Time {
	exe, err := os.Executable()
	if err == nil {
		if st, err := os.Stat(exe); err == nil {
			return st.ModTime().UTC().Truncate(time.Second)
		}
	}
	return time.Now().UTC().Truncate(time.Second)
}

// connectHandler serves the manual connect form on GET, and on POST verifies
// a client-side HMAC proof of the secret and mints a connection token. The
// secret is never sent: the browser computes
//
//	hmac = HMAC-SHA256(secret, nonce + ":" + ts + ":" + payload_json)
//
// and the server recomputes it for comparison. ts is checked for freshness.
func connectHandler(fsys fs.FS, modtime time.Time, secret []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			f, err := fsys.Open("connect.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			rs, ok := f.(io.ReadSeeker)
			if !ok {
				http.Error(w, "not seekable", http.StatusInternalServerError)
				return
			}
			http.ServeContent(w, r, "connect.html", modtime, rs)
		case http.MethodPost:
			handleConnectSign(w, r, secret)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func handleConnectSign(w http.ResponseWriter, r *http.Request, secret []byte) {
	var req struct {
		Ts      int64  `json:"ts"`
		Nonce   string `json:"nonce"`
		Payload string `json:"payload"` // raw JSON string of payload object
		HMAC    string `json:"hmac"`    // hex-encoded HMAC-SHA256
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Nonce == "" || len(req.Nonce) > 128 {
		http.Error(w, "bad nonce", http.StatusBadRequest)
		return
	}
	now := time.Now().Unix()
	if req.Ts < now-30 || req.Ts > now+30 {
		http.Error(w, "stale timestamp", http.StatusUnauthorized)
		return
	}
	msg := req.Nonce + ":" + strconv.FormatInt(req.Ts, 10) + ":" + req.Payload
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(msg))
	want := mac.Sum(nil)
	got, err := hex.DecodeString(req.HMAC)
	if err != nil || !hmac.Equal(want, got) {
		http.Error(w, "bad proof", http.StatusUnauthorized)
		return
	}
	var p struct {
		Protocol   string            `json:"protocol"`
		Parameters map[string]string `json:"parameters"`
		Title      string            `json:"title"`
		Meta       metaMap           `json:"meta"`
		Share      string            `json:"share"`
		TTLSeconds int64             `json:"ttl_seconds"`
	}
	if err := json.Unmarshal([]byte(req.Payload), &p); err != nil {
		http.Error(w, "bad payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	if p.Protocol == "" {
		http.Error(w, "missing protocol", http.StatusBadRequest)
		return
	}
	if !validShare(p.Share) {
		http.Error(w, "bad share", http.StatusBadRequest)
		return
	}
	if p.TTLSeconds < 0 {
		http.Error(w, "bad ttl_seconds", http.StatusBadRequest)
		return
	}
	tp := TokenPayload{
		Protocol:   p.Protocol,
		Parameters: p.Parameters,
		Title:      p.Title,
		Meta:       p.Meta,
		Share:      p.Share,
	}
	// ttl_seconds == 0 (or omitted) mints a token without exp, i.e. one that
	// never expires — the same as `guacweb sign` without --ttl.
	if p.TTLSeconds > 0 {
		tp.Exp = time.Now().Unix() + p.TTLSeconds
	}
	tok := signToken(tp, secret)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"token": tok})
}

func staticHandler(fsys fs.FS, modtime time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		f, err := fsys.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			http.NotFound(w, r)
			return
		}
		rs, ok := f.(io.ReadSeeker)
		if !ok {
			http.Error(w, "not seekable", http.StatusInternalServerError)
			return
		}
		http.ServeContent(w, r, name, modtime, rs)
	})
}

func newMux(sub fs.FS, modtime time.Time, secret []byte, guacdAddr string, recs *recordingStore) *http.ServeMux {
	mux := http.NewServeMux()
	reg := newSessionRegistry()
	registerAdmin(mux, newAdminAuth(secret), reg, recs, guacdAddr, modtime)
	mux.Handle("/websocket-tunnel", tunnelHandler(secret, guacdAddr, reg, recs))
	mux.Handle("/api/check", checkHandler(secret, reg))
	mux.Handle("/connect", connectHandler(sub, modtime, secret))
	static := staticHandler(sub, modtime)
	// The .guac player plays files from the visitor's own disk; it never
	// touches the server's recordings, so it needs no sign-in.
	mux.HandleFunc("GET /player", func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/player.html"
		static.ServeHTTP(w, r2)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("/", static)
	return mux
}

func runServe() {
	guacdAddr := os.Getenv("GUACWEB_GUACD")
	if guacdAddr == "" {
		guacdAddr = "127.0.0.1:4822"
	}
	secret := os.Getenv("GUACWEB_SECRET")
	if secret == "" {
		log.Fatal("GUACWEB_SECRET is required")
	}
	listen := os.Getenv("GUACWEB_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	tlsOn := envBool("GUACWEB_TLS")
	tlsCert := os.Getenv("GUACWEB_TLS_CERT")
	tlsKey := os.Getenv("GUACWEB_TLS_KEY")
	if tlsOn && (tlsCert == "" || tlsKey == "") {
		dir := os.Getenv("GUACWEB_TLS_DIR")
		if dir == "" {
			dir = "/tmp/guacweb-tls"
		}
		c, k, err := ensureSelfSignedCert(dir)
		if err != nil {
			log.Fatalf("self-signed cert: %v", err)
		}
		tlsCert, tlsKey = c, k
		log.Printf("using self-signed cert at %s (browser will warn)", filepath.Dir(c))
	}

	grace, err := parseShareGrace(os.Getenv("GUACWEB_SHARE_GRACE"))
	if err != nil {
		log.Fatal(err)
	}
	shareGrace = grace

	recCfg, err := recordingConfigFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	recs, err := newRecordingStore(recCfg)
	if err != nil {
		log.Fatal(err)
	}
	st := recs.settings()
	limit := "no limit"
	if st.MaxBytes > 0 {
		limit = formatBytes(st.MaxBytes) + " max"
	}
	log.Printf("recording new sessions: %v (mode %s), into %s (%s)", st.Enabled, st.Mode, st.Dir, limit)
	recs.kickRotate()
	// Finish recordings in progress on shutdown, so they end with a valid
	// gzip trailer and sidecar instead of being cut off.
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		s := <-sig
		log.Printf("%v: finishing recordings", s)
		recs.closeAll(5 * time.Second)
		os.Exit(0)
	}()

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatal(err)
	}
	mux := newMux(sub, binaryModtime(), []byte(secret), guacdAddr, recs)

	if tlsOn {
		log.Printf("guacweb listening on %s (https), guacd=%s", listen, guacdAddr)
		if err := http.ListenAndServeTLS(listen, tlsCert, tlsKey, mux); err != nil {
			log.Fatal(err)
		}
		return
	}
	log.Printf("guacweb listening on %s, guacd=%s", listen, guacdAddr)
	if err := http.ListenAndServe(listen, mux); err != nil {
		log.Fatal(err)
	}
}

// ensureSelfSignedCert reuses cert.pem / key.pem in dir if both exist and the
// cert is still valid; otherwise generates a fresh ECDSA P-256 self-signed
// pair valid for one year. Returns the cert and key paths.
func ensureSelfSignedCert(dir string) (string, string, error) {
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if certBytes, err := os.ReadFile(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			block, _ := pem.Decode(certBytes)
			if block != nil {
				if c, err := x509.ParseCertificate(block.Bytes); err == nil &&
					time.Now().Before(c.NotAfter) {
					return certPath, keyPath, nil
				}
			}
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "guacweb self-signed"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, h)
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// parseShareGrace reads GUACWEB_SHARE_GRACE: a duration such as 10s, or 0
// for none. Unset is the default.
func parseShareGrace(v string) (time.Duration, error) {
	if v == "" {
		return defaultShareGrace, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("bad GUACWEB_SHARE_GRACE %q: want a duration such as 10s, or 0", v)
	}
	return d, nil
}

func envBool(name string) bool {
	switch strings.ToLower(os.Getenv(name)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func runSign(args []string) {
	secret := os.Getenv("GUACWEB_SECRET")
	if secret == "" {
		log.Fatal("GUACWEB_SECRET is required")
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: guacweb sign <protocol> [key=value ...] [--ttl=24h] [--title=…] [--meta=key=value ...] [--share=separate|single-operator|multi-operator|exclusive]")
		os.Exit(2)
	}
	var ttl time.Duration
	var protocol, title, share string
	var meta metaMap
	params := map[string]string{}
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--ttl="):
			d, err := time.ParseDuration(strings.TrimPrefix(a, "--ttl="))
			if err != nil {
				log.Fatalf("bad --ttl: %v", err)
			}
			ttl = d
		case strings.HasPrefix(a, "--title="):
			title = strings.TrimPrefix(a, "--title=")
		case strings.HasPrefix(a, "--meta="):
			k, v, ok := strings.Cut(strings.TrimPrefix(a, "--meta="), "=")
			if !ok {
				log.Fatalf("expected --meta=key=value, got %q", a)
			}
			meta = meta.set(k, v)
		case strings.HasPrefix(a, "--share="):
			share = strings.TrimPrefix(a, "--share=")
			if !validShare(share) {
				log.Fatalf("bad --share %q: want separate, single-operator, multi-operator or exclusive", share)
			}
		case protocol == "":
			protocol = a
		default:
			i := strings.Index(a, "=")
			if i < 0 {
				log.Fatalf("expected key=value, got %q", a)
			}
			params[a[:i]] = a[i+1:]
		}
	}
	p := TokenPayload{Protocol: protocol, Parameters: params, Title: title, Meta: meta, Share: share}
	if ttl > 0 {
		p.Exp = time.Now().Add(ttl).Unix()
	}
	fmt.Println(signToken(p, []byte(secret)))
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "sign":
			runSign(os.Args[2:])
			return
		case "admin-login":
			runAdminLogin(os.Args[2:])
			return
		case "serve":
			runServe()
			return
		}
	}
	runServe()
}
