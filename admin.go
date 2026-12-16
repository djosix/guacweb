package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The admin page lives outside static/ so it is served only at /admin.
//
//go:embed admin/index.html
var adminHTML []byte

const (
	// adminSessionTTL is how long an admin stays signed in. Every login
	// issues a fresh session, so signing in again pushes expiry out.
	adminSessionTTL = 7 * 24 * time.Hour
	adminCookie     = "guacweb_admin"
)

// liveSession is one open guacd connection, as listed to admins: an owner
// tunnel's, or a shared session's.
type liveSession struct {
	ID       string    `json:"id"`
	Protocol string    `json:"protocol"`
	Title    string    `json:"title,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	Port     string    `json:"port,omitempty"`
	Username string    `json:"username,omitempty"`
	Client   string    `json:"client"`
	Started  time.Time `json:"started"`
	Viewers  int       `json:"viewers"`
	// Recording is the session's recording, relative to the recording
	// directory, if it is being recorded.
	Recording string `json:"recording,omitempty"`
	// Meta is the token's meta: labels for admins, in the token's order.
	// A shared session's is the meta of the token that opened it.
	Meta metaMap `json:"meta,omitempty"`
	// Share is the session's share mode. A shared session lists the people
	// in it, in the order they joined, and Waiting, the ID of the one whose
	// control is kept for them while they reconnect. Admins are never
	// among them.
	Share        string            `json:"share"`
	Participants []participantView `json:"participants,omitempty"`
	Waiting      string            `json:"waiting,omitempty"`

	// guacdID is guacd's connection ID ("$uuid"). Anyone who can reach guacd
	// can join with it, read-write, so it never leaves the server: admins
	// address sessions by ID instead.
	guacdID string
	closed  chan struct{}
	shared  *sharedSession
	echo    *pointerEcho
}

type sessionRegistry struct {
	mu       sync.Mutex
	sessions map[string]*liveSession
	targets  map[string]*target // by targetKey

	// shareGrace, shareAnchorWait and shareEndWait as of the registry's
	// making.
	grace, anchorWait, endWait time.Duration
}

func newSessionRegistry() *sessionRegistry {
	return &sessionRegistry{
		sessions:   map[string]*liveSession{},
		targets:    map[string]*target{},
		grace:      shareGrace,
		anchorWait: shareAnchorWait,
		endWait:    shareEndWait,
	}
}

func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// add registers s under a fresh random ID and returns that ID.
func (r *sessionRegistry) add(s *liveSession) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addLocked(s)
}

func (r *sessionRegistry) addLocked(s *liveSession) string {
	s.ID = randomID()
	s.closed = make(chan struct{})
	r.sessions[s.ID] = s
	log.Printf("session %s opened (%s %s:%s from %s, %s)", s.ID, s.Protocol, s.Hostname, s.Port, s.Client, s.Share)
	return s.ID
}

// setRecording notes the file a session is being recorded to.
func (r *sessionRegistry) setRecording(id, rel string) {
	r.mu.Lock()
	if s, ok := r.sessions[id]; ok {
		s.Recording = rel
	}
	r.mu.Unlock()
}

// remove unregisters a session and closes every viewer watching it.
func (r *sessionRegistry) remove(id string) {
	r.mu.Lock()
	s, ok := r.sessions[id]
	delete(r.sessions, id)
	r.mu.Unlock()
	if ok {
		close(s.closed)
		log.Printf("session %s closed", id)
	}
}

// list returns a snapshot of the open sessions, oldest first.
func (r *sessionRegistry) list() []liveSession {
	r.mu.Lock()
	out := make([]liveSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		v := *s
		if s.shared != nil {
			v.Participants, v.Waiting = s.shared.views()
		}
		out = append(out, v)
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Started.Equal(out[j].Started) {
			return out[i].Started.Before(out[j].Started)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// watched is what an admin's tunnel needs of the session it shows.
type watched struct {
	guacdID  string
	closed   <-chan struct{}
	echo     *pointerEcho
	release  func() // called when the admin leaves
	terminal bool   // guacd draws it as its terminal
}

// watch looks up a session for an admin and counts the admin in.
func (r *sessionRegistry) watch(id string) (watched, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return watched{}, false
	}
	s.Viewers++
	var once sync.Once
	release := func() {
		once.Do(func() {
			r.mu.Lock()
			s.Viewers--
			r.mu.Unlock()
		})
	}
	return watched{s.guacdID, s.closed, s.echo, release, terminalProtocol(s.Protocol)}, true
}

// Admin login proofs are "<exp>.<nonce>.<hex hmac>" with
//
//	hmac = HMAC-SHA256(GUACWEB_SECRET, "guacweb-admin-login:" + exp + ":" + nonce)
//
// so only someone who knows the secret can make one, and the secret itself
// is never sent. exp (Unix seconds) is chosen by whoever mints the proof; 0
// means it never expires. A proof signs in once: through second exp, or at
// any time if exp is 0.
func adminLoginMAC(secret []byte, exp int64, nonce string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("guacweb-admin-login:" + strconv.FormatInt(exp, 10) + ":" + nonce))
	return mac.Sum(nil)
}

// mintAdminLogin makes a proof valid through exp; a zero exp never expires.
func mintAdminLogin(secret []byte, exp time.Time) string {
	var e int64
	if !exp.IsZero() {
		e = exp.Unix()
	}
	nonce := randomID()
	return strconv.FormatInt(e, 10) + "." + nonce + "." + hex.EncodeToString(adminLoginMAC(secret, e, nonce))
}

var (
	errLoginMalformed = errors.New("malformed")
	errLoginSignature = errors.New("bad signature")
	errLoginExpired   = errors.New("expired")
	errLoginUsed      = errors.New("already used")
)

func validNonce(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// adminAuth verifies login proofs and issues stateless session cookies,
// signed with a key derived from the secret. Changing GUACWEB_SECRET
// invalidates every proof and signs every admin out.
type adminAuth struct {
	secret []byte
	key    []byte
	now    func() time.Time

	// used holds every redeemed proof that has not expired yet, keyed by
	// its MAC, with its exp (0 = kept for good). It lives in memory only:
	// after a restart, an unexpired proof works once more.
	mu   sync.Mutex
	used map[string]int64
}

func newAdminAuth(secret []byte) *adminAuth {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("guacweb-admin-session-v1"))
	return &adminAuth{secret: secret, key: mac.Sum(nil), now: time.Now, used: map[string]int64{}}
}

func (a *adminAuth) redeemLogin(proof string) error {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || parts[0] == "" || strings.Trim(parts[0], "0123456789") != "" || !validNonce(parts[1]) {
		return errLoginMalformed
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return errLoginMalformed
	}
	sig, err := hex.DecodeString(parts[2])
	if err != nil {
		return errLoginMalformed
	}
	if !hmac.Equal(sig, adminLoginMAC(a.secret, exp, parts[1])) {
		return errLoginSignature
	}
	now := a.now().Unix()
	if exp != 0 && now > exp {
		return errLoginExpired
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, e := range a.used {
		if e != 0 && now > e {
			delete(a.used, k) // expired: no longer redeemable anyway
		}
	}
	// Key on the decoded MAC so "AB" and "ab" are the same proof.
	k := string(sig)
	if _, dup := a.used[k]; dup {
		return errLoginUsed
	}
	a.used[k] = exp
	return nil
}

func (a *adminAuth) sign(label, v string) []byte {
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(label + ":" + v))
	return mac.Sum(nil)
}

// issueSession returns a session cookie value "<exp>.<base64url mac>".
func (a *adminAuth) issueSession() (string, time.Time) {
	exp := a.now().Add(adminSessionTTL).Truncate(time.Second)
	e := strconv.FormatInt(exp.Unix(), 10)
	return e + "." + base64.RawURLEncoding.EncodeToString(a.sign("session", e)), exp
}

// checkSession returns the session's expiry if it is valid.
func (a *adminAuth) checkSession(v string) (time.Time, bool) {
	e, sigStr, ok := strings.Cut(v, ".")
	if !ok {
		return time.Time{}, false
	}
	exp, err := strconv.ParseInt(e, 10, 64)
	if err != nil || a.now().Unix() > exp {
		return time.Time{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || !hmac.Equal(sig, a.sign("session", e)) {
		return time.Time{}, false
	}
	return time.Unix(exp, 0), true
}

// session returns the request's session cookie if it is valid.
func (a *adminAuth) session(r *http.Request) (string, time.Time, bool) {
	c, err := r.Cookie(adminCookie)
	if err != nil {
		return "", time.Time{}, false
	}
	exp, ok := a.checkSession(c.Value)
	return c.Value, exp, ok
}

// csrf derives the anti-CSRF token for a session. The viewer WebSocket needs
// it besides the cookie: browsers send SameSite cookies on handshakes from
// other origins of the same site (another port or subdomain), but those
// origins cannot read /admin/sessions to learn this token.
func (a *adminAuth) csrf(session string) string {
	return hex.EncodeToString(a.sign("csrf", session))
}

// csrfHeader carries the csrf token on admin requests that change state.
// Browsers only let other origins send it after a CORS preflight, which
// guacweb never grants.
const csrfHeader = "X-CSRF-Token"

func (a *adminAuth) checkCSRF(session, token string) bool {
	return token != "" && hmac.Equal([]byte(token), []byte(a.csrf(session)))
}

// requireAdmin returns the request's admin session, or answers 401.
func (a *adminAuth) requireAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	sess, _, ok := a.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "now": a.now().Unix()})
	}
	return sess, ok
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// setAdminCookie sets (or, with maxAge < 0, clears) the session cookie.
// Over HTTPS it is SameSite=None and Partitioned (CHIPS), so the console
// also works inside an <iframe> on another site, such as an operator's
// dashboard that opens it framed. Partitioned, the cookie is kept per
// top-level site: a console framed by one site is signed in for that site
// alone, and a page of any other site that frames or calls guacweb gets no
// cookie at all. Over plain HTTP (no Secure, which None needs) it stays
// SameSite=Strict.
func setAdminCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	c := &http.Cookie{
		Name:     adminCookie,
		Value:    value,
		Path:     "/admin",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	}
	if !c.Secure {
		http.SetCookie(w, c)
		return
	}
	c.SameSite = http.SameSiteNoneMode
	// http.Cookie has no Partitioned before Go 1.23.
	w.Header().Add("Set-Cookie", c.String()+"; Partitioned")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// registerAdmin mounts the admin console:
//
//	GET  /admin                    the console page; /admin?login=<proof> signs in
//	POST /admin/login              {"login": proof} → session cookie
//	POST /admin/logout             clears the cookie
//	GET  /admin/sessions           open sessions, plus the csrf token for viewing
//	GET  /admin/websocket-tunnel   read-only view of one session (?id=&csrf=),
//	                               or control of it with control=1
//
// and the recordings (see registerRecordingAdmin).
func registerAdmin(mux *http.ServeMux, auth *adminAuth, reg *sessionRegistry, recs *recordingStore, guacdAddr string, modtime time.Time) {
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.ServeContent(w, r, "admin.html", modtime, bytes.NewReader(adminHTML))
	})

	mux.HandleFunc("POST /admin/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Login string `json:"login"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		if err := auth.redeemLogin(req.Login); err != nil {
			log.Printf("admin login failed from %s: %v", r.RemoteAddr, err)
			code := http.StatusUnauthorized
			if err == errLoginMalformed {
				code = http.StatusBadRequest
			}
			// now lets the browser correct its clock and sign again.
			writeJSON(w, code, map[string]any{"error": err.Error(), "now": auth.now().Unix()})
			return
		}
		log.Printf("admin login from %s", r.RemoteAddr)
		sess, exp := auth.issueSession()
		setAdminCookie(w, r, sess, int(adminSessionTTL/time.Second))
		writeJSON(w, http.StatusOK, map[string]any{"exp": exp.Unix()})
	})

	mux.HandleFunc("POST /admin/logout", func(w http.ResponseWriter, r *http.Request) {
		setAdminCookie(w, r, "", -1)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /admin/sessions", func(w http.ResponseWriter, r *http.Request) {
		sess, exp, ok := auth.session(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "now": auth.now().Unix()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"sessions":  reg.list(),
			"exp":       exp.Unix(),
			"csrf":      auth.csrf(sess),
			"recording": recs.settings(),
		})
	})

	mux.HandleFunc("GET /admin/websocket-tunnel", func(w http.ResponseWriter, r *http.Request) {
		sess, _, ok := auth.session(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		q := r.URL.Query()
		if !hmac.Equal([]byte(q.Get("csrf")), []byte(auth.csrf(sess))) {
			http.Error(w, "bad csrf token", http.StatusForbidden)
			return
		}
		id := q.Get("id")
		ws, ok := reg.watch(id)
		if !ok {
			http.Error(w, "no such session", http.StatusNotFound)
			return
		}
		defer ws.release()

		// Joining an existing connection: `select` takes guacd's connection
		// ID instead of a protocol, and read-only=true makes guacd drop this
		// user's input and size changes.
		p := &TokenPayload{
			Protocol:   ws.guacdID,
			Parameters: map[string]string{"read-only": "true"},
		}
		ci := clientInfoFromQuery(q)
		ci.Audio = nil // a wall of sessions must not all play sound
		opt := tunnelOptions{
			label:    "view " + id,
			readOnly: true,
			stop:     ws.closed,
		}
		if q.Get("control") == "1" {
			// Read-write in guacd, whatever the session's share mode, for
			// keyboard, pointer and clipboard alone (see adminGate). Nobody
			// in the session is told.
			p.Parameters["read-only"] = ""
			g := &adminGate{echo: ws.echo, terminal: ws.terminal}
			opt = tunnelOptions{
				label:   "control " + id,
				input:   g.fromBrowser,
				opened:  func(t *tunnel) { g.attach(t.toGuacd) },
				release: g.release,
				stop:    ws.closed,
			}
			log.Printf("admin %s took control of session %s", r.RemoteAddr, id)
		} else {
			log.Printf("admin %s watching session %s", r.RemoteAddr, id)
		}
		serveTunnel(w, r, guacdAddr, p, ci, opt)
	})

	registerRecordingAdmin(mux, auth, recs)
}

// registerRecordingAdmin mounts the recordings:
//
//	GET  /admin/recordings            every recording, storage use and settings
//	PUT  /admin/recordings/settings   {"mode": "default"|"on"|"off"}
//	GET  /admin/recordings/file       one recording (?path=), as stored, or as
//	                                  plain .guac with format=guac
//	POST /admin/recordings/download   form: csrf, path... → zip of plain .guac
//	POST /admin/recordings/delete     {"paths": [...]}
//
// PUT and the delete POST need the csrf token in the X-CSRF-Token header.
func registerRecordingAdmin(mux *http.ServeMux, auth *adminAuth, recs *recordingStore) {
	mux.HandleFunc("GET /admin/recordings", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.requireAdmin(w, r); !ok {
			return
		}
		entries, usage := recs.list()
		if entries == nil {
			entries = []recordingEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"recordings": entries,
			"usage":      usage,
			"settings":   recs.settings(),
		})
	})

	mux.HandleFunc("PUT /admin/recordings/settings", func(w http.ResponseWriter, r *http.Request) {
		sess, ok := auth.requireAdmin(w, r)
		if !ok {
			return
		}
		if !auth.checkCSRF(sess, r.Header.Get(csrfHeader)) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "bad csrf token"})
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		st, err := recs.setMode(req.Mode)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, errBadRecordingMode) {
				code = http.StatusBadRequest
			}
			writeJSON(w, code, map[string]any{"error": err.Error()})
			return
		}
		log.Printf("admin %s set recording to %s (recording new sessions: %v)", r.RemoteAddr, st.Mode, st.Enabled)
		writeJSON(w, http.StatusOK, st)
	})

	mux.HandleFunc("GET /admin/recordings/file", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.requireAdmin(w, r); !ok {
			return
		}
		q := r.URL.Query()
		rel, full, err := recs.resolve(q.Get("path"))
		if err != nil {
			recordingPathError(w, err)
			return
		}
		f, err := os.Open(full)
		if err != nil {
			recordingPathError(w, err)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			recordingPathError(w, err)
			return
		}
		gz := strings.HasSuffix(rel, ".gz")
		plain := gz && q.Get("format") == "guac"
		disposition := "inline"
		if q.Get("download") != "" {
			disposition = "attachment"
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Disposition", mime.FormatMediaType(disposition,
			map[string]string{"filename": recordingDownloadName(rel, plain)}))
		if plain {
			h.Set("Content-Type", "application/octet-stream")
			complete := recs.gzipComplete(rel)
			if complete {
				// The gzip trailer's length, mod 4 GiB, for progress bars.
				if n, err := gzipISize(f, fi.Size()); err == nil {
					h.Set("X-Guacweb-Length", strconv.FormatUint(uint64(n), 10))
				}
			}
			// A finished recording goes out as stored, for the browser to
			// inflate: no work here and a third of the bytes. Downloads are
			// inflated here instead, so every browser saves plain .guac.
			if complete && disposition == "inline" && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				h.Set("Content-Encoding", "gzip")
				h.Set("Vary", "Accept-Encoding")
				http.ServeContent(w, r, "", fi.ModTime(), f)
				return
			}
			if err := copyGunzip(w, f); err != nil {
				log.Printf("send recording %s: %v", rel, err)
			}
			return
		}
		if gz {
			h.Set("Content-Type", "application/gzip")
		} else {
			h.Set("Content-Type", "application/octet-stream")
		}
		http.ServeContent(w, r, path.Base(rel), fi.ModTime(), f)
	})

	// A form POST, so the browser streams the zip straight to disk.
	mux.HandleFunc("POST /admin/recordings/download", func(w http.ResponseWriter, r *http.Request) {
		sess, ok := auth.requireAdmin(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad form"})
			return
		}
		if !auth.checkCSRF(sess, r.PostForm.Get("csrf")) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "bad csrf token"})
			return
		}
		var rels, fulls []string
		seen := map[string]bool{}
		for _, p := range r.PostForm["path"] {
			rel, full, err := recs.resolve(p)
			if err != nil {
				recordingPathError(w, err)
				return
			}
			if !seen[rel] {
				seen[rel] = true
				rels = append(rels, rel)
				fulls = append(fulls, full)
			}
		}
		if len(rels) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "no recordings"})
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "application/zip")
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
			"filename": "guacweb-recordings-" + time.Now().Format("20060102-150405") + ".zip",
		}))
		if err := writeRecordingsZip(w, rels, fulls); err != nil {
			log.Printf("recordings zip: %v", err)
		}
	})

	mux.HandleFunc("POST /admin/recordings/delete", func(w http.ResponseWriter, r *http.Request) {
		sess, ok := auth.requireAdmin(w, r)
		if !ok {
			return
		}
		if !auth.checkCSRF(sess, r.Header.Get(csrfHeader)) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "bad csrf token"})
			return
		}
		var req struct {
			Paths []string `json:"paths"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		deleted := []string{}
		failed := map[string]string{}
		for _, p := range req.Paths {
			if err := recs.remove(p); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					err = errors.New("not found")
				}
				failed[p] = err.Error()
				continue
			}
			deleted = append(deleted, p)
		}
		if len(deleted) > 0 {
			log.Printf("admin %s deleted %d recording(s)", r.RemoteAddr, len(deleted))
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted, "failed": failed})
	})
}

func recordingPathError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such recording"})
	case errors.Is(err, errBadRecordingPath):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
	default:
		log.Printf("recording: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "cannot read recording"})
	}
}

func runAdminLogin(args []string) {
	secret := os.Getenv("GUACWEB_SECRET")
	if secret == "" {
		log.Fatal("GUACWEB_SECRET is required")
	}
	base := ""
	ttl := 10 * time.Second
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--url="):
			base = strings.TrimRight(strings.TrimPrefix(a, "--url="), "/")
		case strings.HasPrefix(a, "--ttl="):
			d, err := time.ParseDuration(strings.TrimPrefix(a, "--ttl="))
			if err != nil || d < 0 {
				log.Fatalf("bad --ttl: want a duration such as 10s or 1h, or 0 for never")
			}
			ttl = d
		default:
			fmt.Fprintln(os.Stderr, "usage: guacweb admin-login [--ttl=10s|0] [--url=https://guacweb.example.com]")
			os.Exit(2)
		}
	}
	// --ttl=0 mints a proof that never expires.
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	proof := mintAdminLogin([]byte(secret), exp)
	if base == "" {
		fmt.Println(proof)
		return
	}
	fmt.Println(base + "/admin?login=" + proof)
}
