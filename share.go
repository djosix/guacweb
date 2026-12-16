package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Shared sessions.
//
// A token's "share" says what happens when more than one tunnel opens the
// same target: the same protocol, host, port and account (see targetKey).
//
//	separate         every tunnel is a guacd connection of its own (default)
//	single-operator  one guacd connection: one person operates, others watch
//	multi-operator   one guacd connection that everyone operates
//	exclusive        one guacd connection, one person: others are turned away
//
// The mode of the target's open sessions applies, whatever a later token
// says: the first one opened decides until they have all closed.
//
// For the last three, guacweb opens the guacd connection itself, as its
// owner, on a connection of its own (the anchor) that shows nothing: it
// answers guacd's sync, keeps the connection open while people come and
// go, and feeds the recording. Each person joins that connection the way
// an admin viewer does: read-write, unless their token is read-only, with
// guacweb deciding whose input goes through. guacd fixes read-only when a
// user joins, so handing control over is guacweb's alone and needs no
// reconnect.

const (
	shareSeparate  = "separate"
	shareSingle    = "single-operator"
	shareMulti     = "multi-operator"
	shareExclusive = "exclusive"
)

// shareOpcode carries guacweb's own messages on a shared session's tunnel:
// the session's state to the page, and the page's requests back. Neither
// reaches guacd, and guacamole-common-js ignores opcodes it does not know.
const shareOpcode = "guacweb-share"

// defaultShareGrace is how long a shared session outlives its last person,
// and how long control, or an exclusive seat, is kept for someone who left:
// long enough to reload the page.
const defaultShareGrace = 10 * time.Second

// shareGrace is GUACWEB_SHARE_GRACE, for registries made from now on.
var shareGrace = defaultShareGrace

// shareAnchorWait bounds how long a shared session's guacd connection may
// take to come up.
var shareAnchorWait = 30 * time.Second

// shareEndWait is how long people stay connected to a session that ended,
// for guacd to tell them why itself.
var shareEndWait = time.Second

func validShare(s string) bool {
	switch s {
	case "", shareSeparate, shareSingle, shareMulti, shareExclusive:
		return true
	}
	return false
}

// shareMode returns the share mode a token asks for.
func shareMode(p *TokenPayload) string {
	if p.Share == "" {
		return shareSeparate
	}
	return p.Share
}

func tokenReadOnly(p *TokenPayload) bool { return p.Parameters["read-only"] == "true" }

// terminalProtocol says whether guacd draws a protocol's sessions as its own
// terminal.
func terminalProtocol(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "ssh", "telnet", "kubernetes":
		return true
	}
	return false
}

// metaKey says whether inst presses or releases Meta (Meta_L, Meta_R).
//
// guacd 1.6.0's terminal keeps one Meta state for its whole connection, and
// while Meta is down it ignores "c" and pastes on "v": its Cmd+C and Cmd+V.
// A page that sends Meta down and never up, as when its window loses focus
// with the key held, so leaves "c" and "v" broken for everyone in the session
// until someone presses Meta again. guacd has no other use for Meta in a
// terminal, so guacweb never passes it on there.
func metaKey(inst []string) bool {
	return len(inst) >= 2 && inst[0] == "key" && (inst[1] == "65511" || inst[1] == "65512")
}

// dropMetaKeys returns a page's frame for a terminal without its Meta key
// events (see metaKey). A frame it cannot read goes on as it is, for guacd to
// judge, as it did before guacweb read any.
func dropMetaKeys(data []byte) []byte {
	if !bytes.Contains(data, []byte("3.key,")) {
		return data
	}
	insts, err := parseFrame(data)
	if err != nil {
		return data
	}
	var out []byte
	dropped := false
	for _, inst := range insts {
		if metaKey(inst) {
			dropped = true
			continue
		}
		out = append(out, encodeInstruction(inst...)...)
	}
	if !dropped {
		return data
	}
	return out
}

// guacd's default port for each protocol, for a token that names none.
var defaultPorts = map[string]string{
	"ssh": "22", "telnet": "23", "rdp": "3389", "vnc": "5900", "kubernetes": "8080",
}

// targetKey names the target a token opens: tokens with the same key reach
// the same account on the same machine, and share its session if their
// mode says so.
func targetKey(p *TokenPayload) string {
	param := func(k string) string { return strings.TrimSpace(p.Parameters[k]) }
	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	port := param("port")
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
	}
	if port == "" {
		port = defaultPorts[proto]
		if proto == "rdp" && strings.EqualFold(param("security"), "vmconnect") {
			port = "2179"
		}
	}
	parts := []string{proto, strings.ToLower(param("hostname")), port, param("username")}
	switch proto {
	case "rdp":
		// A Hyper-V host serves each VM on one port: the blob names it.
		parts = append(parts, strings.ToLower(param("domain")),
			param("preconnection-id"), param("preconnection-blob"))
	case "vnc":
		// A repeater serves many machines on one port.
		parts = append(parts, strings.ToLower(param("dest-host")), param("dest-port"))
	case "kubernetes":
		ns := param("namespace")
		if ns == "" {
			ns = "default"
		}
		parts = append(parts, ns, param("pod"), param("container"))
	}
	b, _ := json.Marshal(parts) // so no value can pass for two
	return string(b)
}

// validTab returns s if it can be a tab ID: what a page keeps for the life
// of its browser tab, so a reload takes back its place in a shared session.
func validTab(s string) string {
	if len(s) < 16 || len(s) > 64 {
		return ""
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return ""
		}
	}
	return s
}

// guacError is an "error" instruction for the browser.
type guacError struct {
	msg  string
	code int
}

func (e *guacError) instruction() []byte {
	return encodeInstruction("error", e.msg, strconv.Itoa(e.code))
}

var (
	errInUse           = &guacError{"Someone else is using this connection.", guacStatusResourceConflict}
	errOpenedElsewhere = &guacError{"This session was opened again in another tab.", guacStatusSessionConflict}
	errSessionEnded    = &guacError{"The session has ended.", guacStatusSessionClosed}
)

func errHeld(left time.Duration) *guacError {
	return &guacError{fmt.Sprintf("This connection is kept for the person who just left, for %d more seconds.",
		ceilSeconds(left)), guacStatusResourceConflict}
}

func ceilSeconds(d time.Duration) int {
	return max(1, int(math.Ceil(d.Seconds())))
}

// pointerEcho keeps an admin in control out of sight: guacd tells every
// other user of a connection where its pointer went, and pages draw it.
// The moves an admin sends are noted here, and the other tunnels of the
// connection drop the matching moves guacd relays to them.
type pointerEcho struct {
	window time.Duration // how long a move is remembered; echoWindow if 0

	mu     sync.Mutex
	recent []echoPoint
}

type echoPoint struct {
	x, y string
	at   time.Time
}

const (
	echoWindow = time.Second
	echoMax    = 256
)

func (e *pointerEcho) note(x, y string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.trimLocked(now)
	if len(e.recent) >= echoMax {
		e.recent = e.recent[1:]
	}
	e.recent = append(e.recent, echoPoint{x, y, now})
}

// matches says whether a pointer move guacd relays is an admin's.
func (e *pointerEcho) matches(x, y string) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.recent) == 0 {
		return false
	}
	e.trimLocked(time.Now())
	for _, p := range e.recent {
		if p.x == x && p.y == y {
			return true
		}
	}
	return false
}

func (e *pointerEcho) trimLocked(now time.Time) {
	window := e.window
	if window == 0 {
		window = echoWindow
	}
	i := 0
	for i < len(e.recent) && now.Sub(e.recent[i].at) > window {
		i++
	}
	e.recent = e.recent[i:]
}

// heldInput is what one user pressed through guacweb and has not let go
// of, and the streams it opened, so that guacweb can let go for it: guacd
// keeps one Ctrl and one Shift for a terminal's users, and a key left down
// would type for whoever comes next.
type heldInput struct {
	keys map[string]bool
	x, y string
	mask string
	// streams are the open streams, each true if it changes a terminal's
	// look.
	streams map[string]bool
}

func (h *heldInput) open(stream string, look bool) {
	if h.streams == nil {
		h.streams = map[string]bool{}
	}
	h.streams[stream] = look
}

func (h *heldInput) isOpen(stream string) bool {
	_, ok := h.streams[stream]
	return ok
}

func (h *heldInput) isLook(stream string) bool { return h.streams[stream] }

// note records one instruction that went to guacd.
func (h *heldInput) note(inst []string) {
	switch inst[0] {
	case "key":
		if len(inst) >= 3 {
			if h.keys == nil {
				h.keys = map[string]bool{}
			}
			if inst[2] == "0" {
				delete(h.keys, inst[1])
			} else {
				h.keys[inst[1]] = true
			}
		}
	case "mouse":
		if len(inst) >= 3 {
			h.x, h.y, h.mask = inst[1], inst[2], ""
			if len(inst) >= 4 {
				h.mask = inst[3]
			}
		}
	case "end":
		if len(inst) >= 2 {
			delete(h.streams, inst[1])
		}
	}
}

// releases returns the instructions that let go of every key and button
// held down, and forgets them.
func (h *heldInput) releases() []byte {
	var b []byte
	keys := make([]string, 0, len(h.keys))
	for k := range h.keys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b = append(b, encodeInstruction("key", k, "0")...)
	}
	clear(h.keys)
	if h.mask != "" && h.mask != "0" {
		b = append(b, encodeInstruction("mouse", h.x, h.y, "0")...)
		h.mask = "0"
	}
	return b
}

// opensStream says whether a browser instruction opens a stream, which the
// page then waits on guacd to acknowledge.
func opensStream(inst []string) bool {
	switch inst[0] {
	case "clipboard", "file", "pipe", "argv", "audio":
		return len(inst) >= 2
	}
	return false
}

// parseFrame splits one WebSocket frame into its instructions.
func parseFrame(data []byte) ([][]string, error) {
	r := bufio.NewReader(bytes.NewReader(data))
	var out [][]string
	for {
		if _, err := r.Peek(1); err == io.EOF {
			return out, nil
		}
		inst, err := readInstruction(r)
		if err != nil {
			return nil, err
		}
		out = append(out, inst)
	}
}

// target is what the registry knows of one target: the mode its open
// sessions follow and the sessions themselves.
type target struct {
	mode     string
	separate int            // open tunnels of mode separate
	shared   *sharedSession // the shared session, for the other modes
}

// sharedSession is the one guacd connection of a target in a shared mode.
//
// Locks: the registry's mu before s.mu. Neither is held while writing to
// the network: a participant's own goroutines let go of its keys (see
// participant).
type sharedSession struct {
	reg    *sessionRegistry
	key    string
	mode   string
	token  *TokenPayload // the token that opened it, which the anchor uses
	ci     clientInfo    // and its page's handshake
	client string        // and its address
	echo   *pointerEcho
	// terminal: guacd draws the session as its terminal, where nobody's
	// Meta key is passed on (see metaKey).
	terminal bool

	ready     chan struct{} // closed once guacdID or startErr is set
	readyOnce sync.Once
	guacdID   string
	startErr  *guacError
	ended     chan struct{} // closed when the anchor is gone

	mu         sync.Mutex
	parts      []*participant  // present, in join order
	seats      map[string]seat // by tab: the ID and place a tab keeps
	lead       *participant    // the operator; in multi-operator, who sets the size
	hold       *hold           // the lead's role, kept for them after they left
	endTimer   *time.Timer
	seq        int
	over       bool
	live       *liveSession
	endErr     *guacError // guacd's last error to the anchor
	stopAnchor func()
}

type seat struct {
	id  string
	seq int
}

type hold struct {
	tab, id string
	until   time.Time
	timer   *time.Timer
}

func newSharedSession(r *sessionRegistry, key, mode string, tok *TokenPayload, ci clientInfo, client string) *sharedSession {
	return &sharedSession{
		reg: r, key: key, mode: mode, token: tok, ci: ci, client: client,
		echo:     &pointerEcho{},
		terminal: terminalProtocol(tok.Protocol),
		ready:    make(chan struct{}), ended: make(chan struct{}),
		seats: map[string]seat{},
	}
}

// settle records how the anchor's start went, once.
func (s *sharedSession) settle(guacdID string, err *guacError) {
	s.readyOnce.Do(func() {
		s.guacdID, s.startErr = guacdID, err
		close(s.ready)
	})
}

// participant is one person's tunnel in a shared session.
type participant struct {
	s        *sharedSession
	id       string // shown to everyone in the session
	tab      string // known to the page alone
	seq      int
	readOnly bool
	client   string
	meta     metaMap
	joined   time.Time

	notify   chan struct{} // the session changed: tell the page
	gone     chan struct{} // closed when the session lets go of p
	goneOnce sync.Once
	kickErr  *guacError // why, to tell the page

	// What p may send. They change under s.mu, which sends nothing: each
	// time p loses input, revoked counts up, and what p holds down is let
	// go of before anything else of p's reaches guacd.
	input   atomic.Bool // keyboard, pointer, clipboard, uploads
	layout  atomic.Bool // display size and a terminal's look
	revoked atomic.Int64

	mu        sync.Mutex // p's input goes to guacd under mu
	done      bool
	w         func([]byte) error // to guacd, once joined
	toBrowser func([]byte) error // to p's page
	held      heldInput
	released  int64 // revoked, as of the last letting go
}

func (p *participant) kick(why *guacError) {
	p.goneOnce.Do(func() {
		p.kickErr = why
		close(p.gone)
	})
}

func (p *participant) stopReason() *guacError {
	select {
	case <-p.gone:
		return p.kickErr
	default:
		return nil
	}
}

// setRole changes what p may send. s.mu is held.
func (p *participant) setRole(input, layout bool) {
	p.layout.Store(layout)
	if p.input.Swap(input) && !input {
		p.revoked.Add(1)
	}
}

// attach sends p's input to guacd through w from now on.
func (p *participant) attach(w, toBrowser func([]byte) error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.done {
		p.w, p.toBrowser = w, toBrowser
	}
}

// detach lets go of what p holds down, and of p's input for good.
func (p *participant) detach() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w != nil {
		if b := p.held.releases(); len(b) > 0 {
			_ = p.w(b)
		}
	}
	p.done, p.w, p.toBrowser = true, nil, nil
}

// settleLocked lets go of what p holds down if p lost input since it last
// did. p.mu is held.
func (p *participant) settleLocked() error {
	n := p.revoked.Load()
	if n == p.released {
		return nil
	}
	p.released = n
	if p.w == nil {
		return nil
	}
	if b := p.held.releases(); len(b) > 0 {
		return p.w(b)
	}
	return nil
}

func (p *participant) settle() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.settleLocked()
}

// allowedLocked says whether one browser instruction may go on to guacd.
// A stream opened while allowed may run to its end, except one that changes
// a terminal's look: a page keeps one open, ready for the next change, so
// it runs only while the page keeps the layout. Left open, it does nothing.
func (p *participant) allowedLocked(inst []string) bool {
	switch inst[0] {
	case "", "sync", "ack", "nop", "disconnect":
		return true
	case "key":
		return p.input.Load() && !(p.s.terminal && metaKey(inst))
	case "mouse", "touch":
		return p.input.Load()
	case "clipboard", "file", "pipe":
		if p.input.Load() && len(inst) >= 2 {
			p.held.open(inst[1], false)
			return true
		}
	case "argv":
		// The colors only: guacd 1.5.5 changes a terminal's font without
		// taking the terminal's lock, which can crash the session for all.
		if p.layout.Load() && len(inst) >= 4 && inst[3] == "color-scheme" {
			p.held.open(inst[1], true)
			return true
		}
	case "size":
		return p.layout.Load()
	case "blob", "end":
		return len(inst) >= 2 && p.held.isOpen(inst[1]) &&
			(!p.held.isLook(inst[1]) || p.layout.Load())
	}
	return false
}

// forward passes on to guacd what p may send, and turns down the streams
// p may not open, so that its page stops waiting on them.
func (p *participant) forward(insts [][]string) error {
	if len(insts) == 0 {
		return nil
	}
	var refused []byte
	var toBrowser func([]byte) error
	err := func() error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.done || p.w == nil {
			return nil
		}
		toBrowser = p.toBrowser
		if err := p.settleLocked(); err != nil {
			return err
		}
		var out []byte
		for _, inst := range insts {
			switch {
			case p.allowedLocked(inst):
				out = append(out, encodeInstruction(inst...)...)
				p.held.note(inst)
			case opensStream(inst):
				refused = append(refused, encodeInstruction("ack", inst[1],
					"Not allowed", strconv.Itoa(guacStatusClientForbidden))...)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return p.w(out)
	}()
	if err == nil && len(refused) > 0 && toBrowser != nil {
		err = toBrowser(refused)
	}
	return err
}

// fromBrowser takes one frame from p's page: guacweb's own requests are
// handled here, the rest goes to guacd as far as p's role allows.
func (p *participant) fromBrowser(data []byte) error {
	insts, err := parseFrame(data)
	if err != nil {
		return err
	}
	from := 0
	for i, inst := range insts {
		if inst[0] != shareOpcode {
			continue
		}
		if err := p.forward(insts[from:i]); err != nil {
			return err
		}
		from = i + 1
		if len(inst) == 3 && inst[1] == "give" {
			p.s.give(p, inst[2])
		}
	}
	return p.forward(insts[from:])
}

// tell keeps p's page up to date with the session until the tunnel closes.
func (p *participant) tell(t *tunnel) {
	for {
		select {
		case <-p.notify:
			if p.settle() != nil {
				return
			}
			if b := p.s.state(p); b != nil {
				if t.toBrowser(b) != nil {
					return
				}
			}
		case <-t.done:
			return
		}
	}
}

// shareState is what a page is told of its session.
type shareState struct {
	Mode     string        `json:"mode"`
	You      string        `json:"you"`
	Control  bool          `json:"control"`
	Layout   bool          `json:"layout"`
	ReadOnly bool          `json:"read_only,omitempty"`
	Operator string        `json:"operator,omitempty"`
	Waiting  string        `json:"waiting,omitempty"`
	People   []statePerson `json:"people"`
}

type statePerson struct {
	ID       string `json:"id"`
	Control  bool   `json:"control,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// rolesLocked is what p may do.
func (s *sharedSession) rolesLocked(p *participant) (input, layout bool) {
	if p.readOnly {
		return false, false
	}
	layout = p == s.lead
	return layout || s.mode == shareMulti, layout
}

// assignLocked settles who may do what after a change, and tells every
// page. A lead keeps the role until they leave or hand it on; while it is
// kept for someone who left, nobody gets it.
func (s *sharedSession) assignLocked() {
	if s.lead == nil && s.hold == nil {
		for _, p := range s.parts {
			if !p.readOnly {
				s.lead = p
				break
			}
		}
	}
	for _, p := range s.parts {
		p.setRole(s.rolesLocked(p))
		select {
		case p.notify <- struct{}{}:
		default:
		}
	}
}

// state returns p's state message, or nil once p is gone.
func (s *sharedSession) state(p *participant) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.indexLocked(p) < 0 {
		return nil
	}
	st := shareState{Mode: s.mode, You: p.id, ReadOnly: p.readOnly, People: []statePerson{}}
	st.Control, st.Layout = s.rolesLocked(p)
	if s.lead != nil && s.mode == shareSingle {
		st.Operator = s.lead.id
	}
	if s.hold != nil {
		st.Waiting = s.hold.id
	}
	for _, q := range s.parts {
		in, _ := s.rolesLocked(q)
		st.People = append(st.People, statePerson{ID: q.id, Control: in, ReadOnly: q.readOnly})
	}
	b, _ := json.Marshal(st)
	return encodeInstruction(shareOpcode, "state", string(b))
}

func (s *sharedSession) indexLocked(p *participant) int {
	for i, q := range s.parts {
		if q == p {
			return i
		}
	}
	return -1
}

func (s *sharedSession) byTabLocked(tab string) *participant {
	if tab == "" {
		return nil
	}
	for _, p := range s.parts {
		if p.tab == tab {
			return p
		}
	}
	return nil
}

func (s *sharedSession) byIDLocked(id string) *participant {
	for _, p := range s.parts {
		if p.id == id {
			return p
		}
	}
	return nil
}

const displayIDChars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O or 1/I

// newDisplayIDLocked returns 4 characters nobody in s has or had.
func (s *sharedSession) newDisplayIDLocked() string {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		for i := range b {
			b[i] = displayIDChars[int(b[i])%len(displayIDChars)] // 256 is a multiple of 32
		}
		id := string(b[:])
		taken := s.byIDLocked(id) != nil
		for _, st := range s.seats {
			taken = taken || st.id == id
		}
		if !taken {
			return id
		}
	}
}

func (s *sharedSession) insertLocked(p *participant) {
	i := sort.Search(len(s.parts), func(i int) bool { return s.parts[i].seq > p.seq })
	s.parts = append(s.parts, nil)
	copy(s.parts[i+1:], s.parts[i:])
	s.parts[i] = p
}

// admitLocked lets a tunnel in, or says why not. The same tab coming back
// takes over its old tunnel, and takes back the control kept for it.
func (s *sharedSession) admitLocked(tok *TokenPayload, client, tab string) (*participant, *guacError) {
	old := s.byTabLocked(tab)
	if s.mode == shareExclusive && old == nil {
		if len(s.parts) > 0 {
			return nil, errInUse
		}
		if s.hold != nil && s.hold.tab != tab {
			return nil, errHeld(time.Until(s.hold.until))
		}
	}
	p := &participant{
		s: s, tab: tab, readOnly: tokenReadOnly(tok), client: client, meta: tok.Meta,
		joined: time.Now().UTC(), notify: make(chan struct{}, 1), gone: make(chan struct{}),
	}
	if st, ok := s.seats[tab]; tab != "" && ok {
		p.id, p.seq = st.id, st.seq
	} else {
		s.seq++
		p.id, p.seq = s.newDisplayIDLocked(), s.seq
		if tab != "" {
			s.seats[tab] = seat{p.id, p.seq}
		}
	}
	if old != nil {
		s.parts[s.indexLocked(old)] = p
		if s.lead == old {
			s.lead = nil
			if !p.readOnly {
				s.lead = p
			}
		}
		old.setRole(false, false)
		old.kick(errOpenedElsewhere)
	} else {
		s.insertLocked(p)
	}
	if s.hold != nil && tab != "" && s.hold.tab == tab {
		s.hold.timer.Stop()
		s.hold = nil
		if !p.readOnly && s.lead == nil {
			s.lead = p
		}
	}
	if s.endTimer != nil {
		s.endTimer.Stop()
		s.endTimer = nil
	}
	s.assignLocked()
	return p, nil
}

// holdLocked keeps the lead's role for p, who left, until grace passes.
func (s *sharedSession) holdLocked(p *participant, grace time.Duration) {
	h := &hold{tab: p.tab, id: p.id, until: time.Now().Add(grace)}
	h.timer = time.AfterFunc(grace, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.hold != h || s.over {
			return
		}
		s.hold = nil
		s.assignLocked()
	})
	s.hold = h
}

// give hands control from the operator to someone else in the session.
func (s *sharedSession) give(from *participant, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode != shareSingle || s.over || s.lead != from {
		return
	}
	to := s.byIDLocked(id)
	if to == nil || to == from || to.readOnly {
		return
	}
	s.lead = to
	s.assignLocked()
	log.Printf("session %s: %s gave control to %s", s.liveIDLocked(), from.id, to.id)
}

func (s *sharedSession) liveIDLocked() string {
	if s.live != nil {
		return s.live.ID
	}
	return "(starting)"
}

func (s *sharedSession) liveID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveIDLocked()
}

func (s *sharedSession) setEndErr(e *guacError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endErr = e
}

// setStop gives the session the way to close its anchor. It is false if
// the session is already over.
func (s *sharedSession) setStop(f func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return false
	}
	s.stopAnchor = f
	return true
}

// lastWords is what to tell a person whose guacd connection closed with
// nothing said: what guacd last told the anchor, once the anchor is gone.
func (s *sharedSession) lastWords() *guacError {
	select {
	case <-s.ended:
	case <-time.After(2 * time.Second):
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.endErr != nil {
		return s.endErr
	}
	return errSessionEnded
}

// participantView is one person in a shared session, as admins see them.
type participantView struct {
	ID       string    `json:"id"`
	Role     string    `json:"role"` // "operator" or "viewer"
	ReadOnly bool      `json:"read_only,omitempty"`
	Client   string    `json:"client"`
	Joined   time.Time `json:"joined"`
	Meta     metaMap   `json:"meta,omitempty"`
}

// views lists the people in s, and whose control is kept for them.
func (s *sharedSession) views() ([]participantView, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]participantView, 0, len(s.parts))
	for _, p := range s.parts {
		role := "viewer"
		if in, _ := s.rolesLocked(p); in {
			role = "operator"
		}
		out = append(out, participantView{ID: p.id, Role: role, ReadOnly: p.readOnly,
			Client: p.client, Joined: p.joined, Meta: p.meta})
	}
	waiting := ""
	if s.hold != nil {
		waiting = s.hold.id
	}
	return out, waiting
}

// admission is where a tunnel goes: to a guacd connection of its own
// (mode separate), into a shared session, or away, with err.
type admission struct {
	key     string
	s       *sharedSession
	p       *participant
	created bool // p's tunnel starts the session's anchor
	err     *guacError
}

func (r *sessionRegistry) admit(tok *TokenPayload, ci clientInfo, client, tab string) admission {
	key := targetKey(tok)
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.targets[key]
	if t == nil {
		t = &target{mode: shareMode(tok)}
		r.targets[key] = t
	}
	if t.mode == shareSeparate {
		t.separate++
		return admission{key: key}
	}
	created := false
	if t.shared == nil {
		t.shared = newSharedSession(r, key, t.mode, tok, ci, client)
		created = true
	}
	s := t.shared
	s.mu.Lock()
	p, err := s.admitLocked(tok, client, tab)
	s.mu.Unlock()
	if err != nil {
		return admission{key: key, err: err}
	}
	return admission{key: key, s: s, p: p, created: created}
}

func (r *sessionRegistry) releaseSeparate(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.targets[key]; t != nil {
		t.separate--
		if t.separate <= 0 && t.shared == nil {
			delete(r.targets, key)
		}
	}
}

// leave takes p out of its session. The lead's role is kept for them for
// a while if their page can come back; a session nobody is left in ends
// once that long has passed.
func (r *sessionRegistry) leave(p *participant) {
	s := p.s
	r.mu.Lock()
	s.mu.Lock()
	i := s.indexLocked(p)
	if i < 0 || s.over {
		s.mu.Unlock()
		r.mu.Unlock()
		return
	}
	s.parts = append(s.parts[:i], s.parts[i+1:]...)
	p.setRole(false, false)
	if s.lead == p {
		s.lead = nil
		if r.grace > 0 && p.tab != "" {
			s.holdLocked(p, r.grace)
		}
	}
	empty := len(s.parts) == 0
	if empty && r.grace > 0 {
		if s.endTimer != nil {
			s.endTimer.Stop()
		}
		s.endTimer = time.AfterFunc(r.grace, func() { r.expire(s) })
	}
	s.assignLocked()
	s.mu.Unlock()
	r.mu.Unlock()
	if empty && r.grace <= 0 {
		r.expire(s)
	}
}

// expire ends s if nobody is in it.
func (r *sessionRegistry) expire(s *sharedSession) {
	r.mu.Lock()
	s.mu.Lock()
	var after func()
	if !s.over && len(s.parts) == 0 {
		after = r.finishLocked(s, nil)
	}
	s.mu.Unlock()
	r.mu.Unlock()
	if after != nil {
		after()
	}
}

// finishLocked ends s: nobody else gets in, and the func it returns, run
// with no lock held, lets go of everything s holds.
func (r *sessionRegistry) finishLocked(s *sharedSession, why *guacError) func() {
	if s.over {
		return func() {}
	}
	s.over = true
	if t := r.targets[s.key]; t != nil && t.shared == s {
		t.shared = nil
		if t.separate <= 0 {
			delete(r.targets, s.key)
		}
	}
	live := s.live
	if live != nil {
		delete(r.sessions, live.ID)
	}
	if s.endTimer != nil {
		s.endTimer.Stop()
		s.endTimer = nil
	}
	if s.hold != nil {
		s.hold.timer.Stop()
		s.hold = nil
	}
	parts := s.parts
	s.parts, s.lead = nil, nil
	for _, p := range parts {
		p.setRole(false, false)
	}
	stop := s.stopAnchor
	if why == nil {
		why = errSessionEnded
	}
	return func() {
		if live != nil {
			close(live.closed)
			log.Printf("session %s closed", live.ID)
		}
		if stop != nil {
			stop()
		}
		if len(parts) > 0 {
			// Their own connections to guacd end as well, with guacd's
			// word on why: give that a moment to arrive.
			time.AfterFunc(r.endWait, func() {
				for _, p := range parts {
					p.kick(why)
				}
			})
		}
	}
}

func (r *sessionRegistry) finish(s *sharedSession, why *guacError) {
	r.mu.Lock()
	s.mu.Lock()
	after := r.finishLocked(s, why)
	s.mu.Unlock()
	r.mu.Unlock()
	after()
}

// startFailed ends a session whose guacd connection never came up, before
// telling those waiting on it, so that nobody joins it after.
func (r *sessionRegistry) startFailed(s *sharedSession, why *guacError) {
	r.finish(s, why)
	s.settle("", why)
}

// sharedReady lists a session for admins once guacd has its connection up,
// and starts its recording. It is false if the session ended meanwhile.
func (r *sessionRegistry) sharedReady(s *sharedSession, guacdID string, recs *recordingStore) (*recording, bool) {
	tok := s.token
	started := time.Now()
	live := &liveSession{
		Protocol: tok.Protocol,
		Title:    tok.Title,
		Hostname: tok.Parameters["hostname"],
		Port:     tok.Parameters["port"],
		Username: tok.Parameters["username"],
		Meta:     tok.Meta,
		Client:   s.client,
		Started:  started.UTC(),
		Share:    s.mode,
		guacdID:  guacdID,
		shared:   s,
		echo:     s.echo,
	}
	r.mu.Lock()
	s.mu.Lock()
	over := s.over
	if !over {
		r.addLocked(live)
		s.live = live
	}
	s.mu.Unlock()
	r.mu.Unlock()
	if over {
		s.settle("", errSessionEnded)
		return nil, false
	}
	s.settle(guacdID, nil)
	rec := recs.start(recordingMeta{
		Session:  live.ID,
		Protocol: live.Protocol,
		Title:    live.Title,
		Hostname: live.Hostname,
		Port:     live.Port,
		Username: live.Username,
		Meta:     live.Meta,
		Client:   live.Client,
		Started:  started,
	})
	if rec != nil {
		r.setRecording(live.ID, rec.rel)
	}
	return rec, true
}

// runAnchor opens s's guacd connection, as its owner, and keeps it until
// the session ends: it answers sync, keeps the connection from timing out,
// and records what guacd draws.
func (s *sharedSession) runAnchor(guacdAddr string, recs *recordingStore) {
	r := s.reg
	defer close(s.ended)
	conn, err := net.DialTimeout("tcp", guacdAddr, 10*time.Second)
	if err != nil {
		log.Printf("guacd dial (%s): %v", guacdAddr, err)
		r.startFailed(s, &guacError{"Cannot reach guacd at " + guacdAddr + ": " + err.Error(), guacStatusUpstreamNotFound})
		return
	}
	defer conn.Close()
	var wmu sync.Mutex
	write := func(b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		conn.SetWriteDeadline(time.Now().Add(guacdWriteWait))
		_, err := conn.Write(b)
		return err
	}
	stopped := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(stopped)
			_ = write(encodeInstruction("disconnect"))
			conn.Close()
		})
	}
	if !s.setStop(stop) {
		s.settle("", errSessionEnded)
		return
	}

	// The anchor sends no input, and is read-write all the same so that the
	// connection is whole: guacd's VNC, for one, leaves out the clipboard
	// and the pointer when its owner is read-only.
	tok := *s.token
	tok.Parameters = make(map[string]string, len(s.token.Parameters)+1)
	for k, v := range s.token.Parameters {
		tok.Parameters[k] = v
	}
	tok.Parameters["read-only"] = ""
	conn.SetReadDeadline(time.Now().Add(r.anchorWait))
	rw := bufio.NewReadWriter(bufio.NewReaderSize(conn, 64*1024), bufio.NewWriterSize(conn, 64*1024))
	if err := handshake(rw, &tok, s.ci); err != nil {
		log.Printf("handshake failed (shared %s): %v", s.mode, err)
		r.startFailed(s, &guacError{"guacd handshake failed: " + err.Error(), guacStatusUpstreamError})
		return
	}
	inst, err := readInstruction(rw.Reader)
	if err != nil || len(inst) < 2 || inst[0] != "ready" {
		why := &guacError{"guacd closed the connection before it was ready", guacStatusUpstreamError}
		if err == nil && inst[0] == "error" && len(inst) >= 3 {
			code, _ := strconv.Atoi(inst[2])
			why = &guacError{inst[1], code}
		}
		r.startFailed(s, why)
		return
	}
	conn.SetReadDeadline(time.Time{})
	rec, ok := r.sharedReady(s, inst[1], recs)
	if !ok {
		return
	}
	if rec != nil {
		defer rec.close()
	}

	// guacd drops a user it hears nothing from for 15 seconds.
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stopped:
				return
			case <-tick.C:
				if write(encodeInstruction("nop")) != nil {
					return
				}
			}
		}
	}()

	var batch [][]string
	var encs [][]byte
	flush := func() {
		if len(batch) > 0 {
			rec.output(batch, encs)
			clear(batch)
			clear(encs)
			batch, encs = batch[:0], encs[:0]
		}
	}
	handle := func(inst []string) {
		switch inst[0] {
		case "sync":
			if len(inst) >= 2 {
				_ = write(encodeInstruction("sync", inst[1]))
			}
		case "error":
			if len(inst) >= 3 {
				code, _ := strconv.Atoi(inst[2])
				s.setEndErr(&guacError{inst[1], code})
			}
		case "file", "pipe":
			// guacd sends a connection's downloads to its owner.
			if len(inst) >= 2 {
				_ = write(encodeInstruction("ack", inst[1], "Not taken", strconv.Itoa(guacStatusUnsupported)))
			}
		case "mouse":
			// Where someone moved the pointer: guacd tells everyone else,
			// and the anchor is everyone else.
			if rec != nil && len(inst) >= 3 {
				flush()
				mask := ""
				if len(inst) >= 4 {
					mask = inst[3]
				}
				rec.mouse(inst[1], inst[2], mask)
				return
			}
		}
		if rec != nil {
			batch = append(batch, inst)
			encs = append(encs, encodeInstruction(inst...))
		}
	}
	for {
		inst, err := readInstruction(rw.Reader)
		if err != nil {
			break
		}
		handle(inst)
		for err == nil && rw.Reader.Buffered() > 0 && len(batch) < 256 {
			if inst, err = readInstruction(rw.Reader); err == nil {
				handle(inst)
			}
		}
		flush()
		if err != nil {
			break
		}
	}
	select {
	case <-stopped:
	default:
		log.Printf("session %s: guacd closed its connection", s.liveID())
	}
	r.mu.Lock()
	s.mu.Lock()
	after := r.finishLocked(s, s.endErr)
	s.mu.Unlock()
	r.mu.Unlock()
	after()
}

// serveParticipant runs one person's tunnel into a shared session.
func serveParticipant(t *tunnel, guacdAddr string, recs *recordingStore, a admission, tok *TokenPayload, ci clientInfo) {
	s, p := a.s, a.p
	if a.created {
		go s.runAnchor(guacdAddr, recs)
	}
	defer s.reg.leave(p)

	timeout := time.NewTimer(s.reg.anchorWait + 5*time.Second)
	defer timeout.Stop()
	select {
	case <-s.ready:
	case <-p.gone:
		t.sayError(p.kickErr)
		return
	case <-timeout.C:
		t.sayError(&guacError{"The session took too long to start.", guacStatusUpstreamTimeout})
		return
	}
	if s.startErr != nil {
		t.sayError(s.startErr)
		return
	}

	// Join the session's guacd connection: read-only there too if the token
	// is. The colors a page asks for are the first page's to pick.
	jp := &TokenPayload{Protocol: s.guacdID, Parameters: make(map[string]string, len(tok.Parameters)+1)}
	for k, v := range tok.Parameters {
		jp.Parameters[k] = v
	}
	jp.Parameters["read-only"] = ""
	if p.readOnly {
		jp.Parameters["read-only"] = "true"
	}
	ci.ColorScheme = ""
	t.bridge(guacdAddr, jp, ci, tunnelOptions{
		label:   "shared " + p.id,
		input:   p.fromBrowser,
		release: p.detach,
		opened: func(t *tunnel) {
			p.attach(t.toGuacd, t.toBrowser)
			go p.tell(t)
		},
		echo:      s.echo,
		stop:      p.gone,
		stopErr:   p.stopReason,
		lastWords: s.lastWords,
	})
}

// adminGate passes on an admin's input in control of a session: keyboard,
// pointer and clipboard, never a display size or a terminal's look, which
// would change everyone's screen.
type adminGate struct {
	mu       sync.Mutex
	w        func([]byte) error
	echo     *pointerEcho
	terminal bool // so no Meta key is passed on (see metaKey)
	held     heldInput
}

func (g *adminGate) fromBrowser(data []byte) error {
	insts, err := parseFrame(data)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []byte
	for _, inst := range insts {
		ok := false
		switch inst[0] {
		case "", "sync", "ack", "nop", "disconnect", "touch":
			ok = true
		case "key":
			ok = !(g.terminal && metaKey(inst))
		case "mouse":
			ok = true
			if len(inst) >= 3 {
				g.echo.note(inst[1], inst[2]) // before guacd can relay it
			}
		case "clipboard":
			if len(inst) >= 2 {
				g.held.open(inst[1], false)
				ok = true
			}
		case "blob", "end":
			ok = len(inst) >= 2 && g.held.isOpen(inst[1])
		}
		if ok {
			out = append(out, encodeInstruction(inst...)...)
			g.held.note(inst)
		}
	}
	if len(out) == 0 || g.w == nil {
		return nil
	}
	return g.w(out)
}

func (g *adminGate) attach(w func([]byte) error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.w = w
}

func (g *adminGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.w != nil {
		if b := g.held.releases(); len(b) > 0 {
			_ = g.w(b)
		}
	}
	g.w = nil
}

// checkResult answers POST /api/check: would a tunnel with this token get
// in now, and as what. Admins are never counted.
type checkResult struct {
	OK         bool   `json:"ok"`
	Share      string `json:"share"`
	Role       string `json:"role,omitempty"`
	Resume     bool   `json:"resume,omitempty"`
	Reason     string `json:"reason,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"`
	Connected  int    `json:"connected"`
}

func (r *sessionRegistry) check(tok *TokenPayload, tab string) checkResult {
	ro := tokenReadOnly(tok)
	role := func(operator bool) string {
		if operator && !ro {
			return "operator"
		}
		return "viewer"
	}
	key := targetKey(tok)
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.targets[key]
	if t == nil {
		return checkResult{OK: true, Share: shareMode(tok), Role: role(true)}
	}
	if t.shared == nil {
		return checkResult{OK: true, Share: t.mode, Role: role(true), Connected: t.separate}
	}
	s := t.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.byTabLocked(tab)
	held := s.hold != nil && tab != "" && s.hold.tab == tab
	res := checkResult{OK: true, Share: s.mode, Connected: len(s.parts), Resume: old != nil || held}
	switch s.mode {
	case shareExclusive:
		if old == nil && len(s.parts) > 0 {
			return checkResult{Share: s.mode, Reason: "in-use", Connected: len(s.parts)}
		}
		if s.hold != nil && !held {
			return checkResult{Share: s.mode, Reason: "held", Connected: len(s.parts),
				RetryAfter: ceilSeconds(time.Until(s.hold.until))}
		}
		res.Role = role(true)
	case shareMulti:
		res.Role = role(true)
	default:
		switch {
		case old != nil:
			res.Role = role(old == s.lead)
		case held:
			res.Role = role(true)
		default:
			res.Role = role(s.lead == nil && s.hold == nil)
		}
	}
	return res
}

// checkHandler serves POST /api/check. The token is the credential, as on
// the tunnel, so any origin may ask.
func checkHandler(secret []byte, reg *sessionRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		switch r.Method {
		case http.MethodPost:
		case http.MethodOptions:
			h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Content-Type")
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		default:
			h.Set("Allow", "POST, OPTIONS")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Token string `json:"token"`
			Tab   string `json:"tab"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		if req.Token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing token"})
			return
		}
		tok, err := verifyToken(req.Token, secret)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid token: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, reg.check(tok, validTab(req.Tab)))
	}
}
