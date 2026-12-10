package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Session recording.
//
// guacweb already reads every instruction guacd sends to the browser. While
// recording is on, each owner tunnel also writes those instructions, gzipped,
// to a .guac.gz file in the format guacd records itself (and guacenc
// converts), so recording decodes and encodes nothing: it costs one gzip
// write per batch. Only what draws the screen is kept; audio, clipboard and
// file transfer streams are dropped. guacd never echoes a user's own mouse
// back to them, so the owner's pointer moves are added from its input.

const (
	defaultRecordingDir      = "./videos"
	defaultRecordingMaxBytes = 10 << 30
	recordingSettingsName    = ".guacweb-recording.json"

	// recordingMouseInterval is the least time, in ms, between two recorded
	// pointer moves. Button changes are always recorded at once.
	recordingMouseInterval = 50
	// recordingFlushInterval bounds what a crash loses, and how stale an
	// in-progress recording looks to a player.
	recordingFlushInterval = 2 * time.Second
	// recordingRotateEvery runs rotation every so many flushes (30s) while
	// a recording grows.
	recordingRotateEvery = 15
	// recordingQueue is how many batches may wait for the disk. When it
	// fills, the recording stops rather than stall the session.
	recordingQueue = 256
)

const (
	recordingDefault = "default"
	recordingOn      = "on"
	recordingOff     = "off"
)

type recordingConfig struct {
	Dir      string
	MaxBytes int64 // 0: no limit
	Env      *bool // GUACWEB_RECORDING; nil when unset
}

func recordingConfigFromEnv() (recordingConfig, error) {
	c := recordingConfig{Dir: defaultRecordingDir, MaxBytes: defaultRecordingMaxBytes}
	if v := strings.TrimSpace(os.Getenv("GUACWEB_RECORDING")); v != "" {
		on, err := parseOnOff(v)
		if err != nil {
			return c, fmt.Errorf("GUACWEB_RECORDING: %w", err)
		}
		c.Env = &on
	}
	if v := os.Getenv("GUACWEB_RECORDING_DIR"); v != "" {
		c.Dir = v
	}
	if v := strings.TrimSpace(os.Getenv("GUACWEB_RECORDING_MAX_SIZE")); v != "" {
		n, err := parseByteSize(v)
		if err != nil {
			return c, fmt.Errorf("GUACWEB_RECORDING_MAX_SIZE: %w", err)
		}
		c.MaxBytes = n
	}
	return c, nil
}

func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("want on or off, got %q", s)
}

// parseByteSize reads sizes such as 10GiB, 500M or 1073741824. K, M, G and T
// are powers of 1024, with or without a trailing i and B, as Docker reads
// them. 0 means no limit.
func parseByteSize(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	t = strings.TrimSuffix(t, "B")
	t = strings.TrimSuffix(t, "I")
	mult := 1.0
	if n := len(t); n > 0 {
		switch t[n-1] {
		case 'K':
			mult = 1 << 10
		case 'M':
			mult = 1 << 20
		case 'G':
			mult = 1 << 30
		case 'T':
			mult = 1 << 40
		}
		if mult > 1 {
			t = strings.TrimSpace(t[:n-1])
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || !(f >= 0 && f*mult < 9e18) {
		return 0, fmt.Errorf("bad size %q: want e.g. 10GiB, 500M, or 0 for no limit", s)
	}
	return int64(f * mult), nil
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 1, 64) + " " + "KMGTP"[exp:exp+1] + "iB"
}

// recordingMeta is what guacweb knows about a recording it made. It is kept
// next to the recording as <recording>.json. Never passwords.
type recordingMeta struct {
	Session  string     `json:"session,omitempty"`
	Protocol string     `json:"protocol,omitempty"`
	Title    string     `json:"title,omitempty"`
	Hostname string     `json:"hostname,omitempty"`
	Port     string     `json:"port,omitempty"`
	Username string     `json:"username,omitempty"`
	Meta     metaMap    `json:"meta,omitempty"` // the token's meta
	Client   string     `json:"client,omitempty"`
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended,omitempty"`
	Width    int        `json:"width,omitempty"`
	Height   int        `json:"height,omitempty"`
	Error    string     `json:"error,omitempty"`
}

// recordingSettings is the recording switch as the admin console shows it.
type recordingSettings struct {
	// Enabled says whether sessions that start now are recorded.
	Enabled bool `json:"enabled"`
	// Mode is the admin's choice: "default", "on" or "off".
	Mode string `json:"mode"`
	// Default is what "default" means: GUACWEB_RECORDING, else off.
	Default bool `json:"default"`
	// Env is GUACWEB_RECORDING as "on" or "off", or empty when unset.
	Env      string `json:"env,omitempty"`
	Dir      string `json:"dir"`
	MaxBytes int64  `json:"max_bytes"`
}

var (
	errBadRecordingMode = errors.New(`mode must be "default", "on" or "off"`)
	errBadRecordingPath = errors.New("bad recording path")
	errRecordingActive  = errors.New("still recording")
)

// recordingStore owns the recording directory: the admin's on/off choice,
// the recordings in progress, listing, deletion and rotation. Recordings are
// every *.guac and *.guac.gz file under the directory, at any depth, so
// recordings placed there by other tools are listed too. Hidden files and
// directories, and symlinks, are ignored.
type recordingStore struct {
	dir      string
	maxBytes int64
	env      *bool

	mu     sync.Mutex
	mode   string
	active map[string]*recording // by path relative to dir

	cacheMu   sync.Mutex
	metaCache map[string]sidecarCache

	rotateMu sync.Mutex
}

type sidecarCache struct {
	mod  time.Time
	size int64
	meta *recordingMeta
}

func newRecordingStore(c recordingConfig) (*recordingStore, error) {
	dir, err := filepath.Abs(c.Dir)
	if err != nil {
		return nil, err
	}
	s := &recordingStore{
		dir:       dir,
		maxBytes:  c.MaxBytes,
		env:       c.Env,
		mode:      recordingDefault,
		active:    map[string]*recording{},
		metaCache: map[string]sidecarCache{},
	}
	b, err := os.ReadFile(filepath.Join(dir, recordingSettingsName))
	switch {
	case err == nil:
		var st struct {
			Mode string `json:"mode"`
		}
		if json.Unmarshal(b, &st) != nil || !validRecordingMode(st.Mode) {
			return nil, fmt.Errorf("%s: want {\"mode\": \"default\"|\"on\"|\"off\"}", filepath.Join(dir, recordingSettingsName))
		}
		s.mode = st.Mode
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	if s.enabled() {
		if err := s.checkWritable(); err != nil {
			return nil, fmt.Errorf("recording is on, but %s is not writable: %w", dir, err)
		}
	}
	return s, nil
}

func validRecordingMode(m string) bool {
	return m == recordingDefault || m == recordingOn || m == recordingOff
}

func (s *recordingStore) checkWritable() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".guacweb-write-test-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

func (s *recordingStore) settings() recordingSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settingsLocked()
}

func (s *recordingStore) settingsLocked() recordingSettings {
	st := recordingSettings{Mode: s.mode, Dir: s.dir, MaxBytes: s.maxBytes}
	if s.env != nil {
		st.Default = *s.env
		st.Env = recordingOff
		if *s.env {
			st.Env = recordingOn
		}
	}
	st.Enabled = s.mode == recordingOn || s.mode == recordingDefault && st.Default
	return st
}

func (s *recordingStore) enabled() bool {
	return s != nil && s.settings().Enabled
}

// setMode records the admin's choice in the recording directory, so it
// outlives restarts. "default" follows GUACWEB_RECORDING again.
func (s *recordingStore) setMode(mode string) (recordingSettings, error) {
	if !validRecordingMode(mode) {
		return recordingSettings{}, errBadRecordingMode
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return recordingSettings{}, err
	}
	b, _ := json.Marshal(map[string]string{"mode": mode})
	if err := writeFileAtomic(filepath.Join(s.dir, recordingSettingsName), append(b, '\n')); err != nil {
		return recordingSettings{}, err
	}
	s.mode = mode
	return s.settingsLocked(), nil
}

// start begins recording a session if recording is on. It returns nil when
// recording is off or the file cannot be created; the session goes on
// unrecorded either way.
func (s *recordingStore) start(m recordingMeta) *recording {
	if !s.enabled() {
		return nil
	}
	name := recordingFileName(m)
	full := filepath.Join(s.dir, name)
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		log.Printf("recording session %s: %v", m.Session, err)
		return nil
	}
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		log.Printf("recording session %s: %v", m.Session, err)
		return nil
	}
	now := time.Now()
	r := &recording{
		store:   s,
		rel:     name,
		full:    full,
		meta:    m,
		t0:      now,
		ms0:     now.UnixMilli(),
		ch:      make(chan []byte, recordingQueue),
		done:    make(chan struct{}),
		streams: map[string]bool{},
	}
	s.mu.Lock()
	s.active[name] = r
	s.mu.Unlock()
	if err := writeSidecar(full, m); err != nil {
		log.Printf("recording %s: %v", name, err)
	}
	log.Printf("session %s recording to %s", m.Session, full)
	go r.run(f)
	return r
}

func (s *recordingStore) finished(r *recording) {
	s.mu.Lock()
	delete(s.active, r.rel)
	s.mu.Unlock()
	s.kickRotate()
}

// closeAll ends every recording in progress and waits, up to timeout, for
// them to reach the disk.
func (s *recordingStore) closeAll(timeout time.Duration) {
	s.mu.Lock()
	recs := make([]*recording, 0, len(s.active))
	for _, r := range s.active {
		recs = append(recs, r)
	}
	s.mu.Unlock()
	for _, r := range recs {
		r.close()
	}
	deadline := time.After(timeout)
	for _, r := range recs {
		select {
		case <-r.done:
		case <-deadline:
			return
		}
	}
}

// recordingFileName names a recording after when it started and where it
// went: 20261207-153012+0800_rdp_alice@10.0.0.5_3389_3f9c2a1b.guac.gz. The
// time is local (set TZ); the last part starts the session's admin ID.
func recordingFileName(m recordingMeta) string {
	parts := []string{m.Started.Format("20060102-150405-0700")}
	if p := cleanNamePart(m.Protocol, 16); p != "" {
		parts = append(parts, p)
	}
	if target := cleanNamePart(m.Hostname, 64); target != "" {
		if u := cleanNamePart(m.Username, 48); u != "" {
			target = u + "@" + target
		}
		if p := cleanNamePart(m.Port, 8); p != "" {
			target += "_" + p
		}
		parts = append(parts, target)
	}
	id := m.Session
	if len(id) > 8 {
		id = id[:8]
	}
	if id = cleanNamePart(id, 8); id != "" {
		parts = append(parts, id)
	}
	return strings.Join(parts, "_") + ".guac.gz"
}

// cleanNamePart keeps letters, digits, dots and dashes of s, turns every run
// of anything else into one dash, and cuts the result to max bytes.
func cleanNamePart(s string, max int) string {
	var b strings.Builder
	dash := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' {
			if b.Len()+utf8.RuneLen(r) > max {
				break
			}
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 && b.Len() < max {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), ".-")
}

func writeFileAtomic(name string, b []byte) error {
	tmp := filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

func writeSidecar(full string, m recordingMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(full+".json", append(b, '\n'))
}

func readSidecar(name string) *recordingMeta {
	f, err := os.Open(name)
	if err != nil {
		return nil
	}
	defer f.Close()
	var m recordingMeta
	if json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&m) != nil {
		return nil
	}
	return &m
}

// recording is one session being recorded. output and input may be called
// from the tunnel's two goroutines; a third, run, owns the file.
type recording struct {
	store *recordingStore
	rel   string
	full  string
	t0    time.Time
	ms0   int64 // t0 in Unix ms

	ch   chan []byte
	done chan struct{} // closed once the file and its sidecar are final

	mu       sync.Mutex
	meta     recordingMeta
	closed   bool
	lastTS   int64
	streams  map[string]bool // streams that are not drawn: drop their blob and end
	midFrame bool            // something was recorded since the last sync

	mousePos     [3]string // x, y, button mask
	mousePending bool
	mouseAt      int64
	mouseMask    string
	mouseTimer   *time.Timer
}

// stampLocked returns the recording clock in Unix ms. Every sync in the file
// is restamped with it, guacd's and the ones added for pointer moves alike,
// so timestamps only ever grow even when guacd's clock differs from ours.
func (r *recording) stampLocked() int64 {
	ts := r.ms0 + time.Since(r.t0).Milliseconds()
	if ts < r.lastTS {
		ts = r.lastTS
	}
	r.lastTS = ts
	return ts
}

// output records one batch of guacd→browser instructions. encs[i] is
// insts[i] encoded, as already sent to the browser.
func (r *recording) output(insts [][]string, encs [][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	var b []byte
	ts := int64(-1)
	for i, inst := range insts {
		switch op := inst[0]; op {
		case "sync":
			if ts < 0 {
				ts = r.stampLocked()
			}
			args := append([]string{"sync", strconv.FormatInt(ts, 10)}, inst[min(len(inst), 2):]...)
			b = append(b, encodeInstruction(args...)...)
			r.midFrame = false
			continue
		case "blob", "end":
			if len(inst) > 1 && r.streams[inst[1]] {
				if op == "end" {
					delete(r.streams, inst[1])
				}
				continue
			}
		case "audio", "clipboard", "file", "pipe", "argv":
			if len(inst) > 1 {
				r.streams[inst[1]] = true
			}
			continue
		case "body":
			if len(inst) > 2 {
				r.streams[inst[2]] = true
			}
			continue
		case "ready", "args", "nop", "ack", "required", "error", "disconnect",
			"log", "msg", "name", "filesystem", "undefine":
			// Not part of the picture. ready also carries guacd's
			// connection ID, which must not leave the server.
			continue
		case "size":
			if len(inst) >= 4 && inst[1] == "0" {
				if w, err := strconv.Atoi(inst[2]); err == nil && w > r.meta.Width {
					r.meta.Width = w
				}
				if h, err := strconv.Atoi(inst[3]); err == nil && h > r.meta.Height {
					r.meta.Height = h
				}
			}
		}
		b = append(b, encs[i]...)
		r.midFrame = true
	}
	r.sendLocked(b)
}

var mouseOpcode = []byte("5.mouse,")

// input records the owner's pointer from one browser→guacd frame.
func (r *recording) input(data []byte) {
	if !bytes.Contains(data, mouseOpcode) {
		return
	}
	br := bufio.NewReaderSize(bytes.NewReader(data), 64)
	for {
		inst, err := readInstruction(br)
		if err != nil {
			return
		}
		if len(inst) >= 3 && inst[0] == "mouse" {
			mask := ""
			if len(inst) >= 4 {
				mask = inst[3]
			}
			r.mouse(inst[1], inst[2], mask)
		}
	}
}

func (r *recording) mouse(x, y, mask string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.mousePos = [3]string{x, y, mask}
	r.mousePending = true
	since := r.ms0 + time.Since(r.t0).Milliseconds() - r.mouseAt
	if mask != r.mouseMask || since >= recordingMouseInterval {
		r.flushMouseLocked()
		return
	}
	if r.mouseTimer == nil {
		r.mouseTimer = time.AfterFunc(time.Duration(recordingMouseInterval-since)*time.Millisecond, r.mouseTick)
	}
}

func (r *recording) mouseTick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mouseTimer = nil
	if !r.closed && r.mousePending {
		r.flushMouseLocked()
	}
}

// flushMouseLocked records the last pointer position. Players only redraw on
// sync, so a sync follows, unless guacd is midway through drawing a frame:
// then guacd's own sync, moments away, shows the pointer.
func (r *recording) flushMouseLocked() {
	ts := r.stampLocked()
	p := r.mousePos
	b := encodeInstruction("mouse", p[0], p[1], p[2])
	if !r.midFrame {
		b = append(b, encodeInstruction("sync", strconv.FormatInt(ts, 10))...)
	}
	r.mouseAt = ts
	r.mouseMask = p[2]
	r.mousePending = false
	r.sendLocked(b)
}

func (r *recording) sendLocked(b []byte) {
	if len(b) == 0 {
		return
	}
	select {
	case r.ch <- b:
	default:
		r.failLocked(errors.New("the disk could not keep up with the session"))
	}
}

func (r *recording) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failLocked(err)
}

func (r *recording) failLocked(err error) {
	if r.meta.Error == "" {
		r.meta.Error = "recording stopped early: " + err.Error()
		log.Printf("recording %s stopped early: %v", r.rel, err)
	}
	r.closeLocked()
}

// close ends the recording. The file is finished in the background; done is
// closed when it is.
func (r *recording) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closeLocked()
}

func (r *recording) closeLocked() {
	if r.closed {
		return
	}
	r.closed = true
	if r.mouseTimer != nil {
		r.mouseTimer.Stop()
		r.mouseTimer = nil
	}
	close(r.ch)
}

func (r *recording) snapshot() recordingMeta {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.meta
}

// run writes queued batches through gzip. It flushes every couple of seconds
// so a crash loses little and an in-progress recording can be played.
func (r *recording) run(f *os.File) {
	defer close(r.done)
	bw := bufio.NewWriterSize(f, 64<<10)
	zw, _ := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	tick := time.NewTicker(recordingFlushInterval)
	defer tick.Stop()
	var werr error
	dirty := false
	flushes := 0
	for open := true; open; {
		select {
		case b, ok := <-r.ch:
			if !ok {
				open = false
				break
			}
			if werr != nil {
				continue // drain until close
			}
			if _, werr = zw.Write(b); werr != nil {
				r.fail(werr)
			}
			dirty = true
		case <-tick.C:
			if dirty && werr == nil {
				if werr = zw.Flush(); werr == nil {
					werr = bw.Flush()
				}
				if werr != nil {
					r.fail(werr)
				}
				dirty = false
			}
			if flushes++; flushes%recordingRotateEvery == 0 {
				r.store.kickRotate()
			}
		}
	}
	if werr == nil {
		werr = zw.Close()
	}
	if werr == nil {
		werr = bw.Flush()
	}
	if werr == nil {
		werr = f.Sync()
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		r.fail(werr)
	}
	r.mu.Lock()
	ended := time.Now()
	r.meta.Ended = &ended
	meta := r.meta
	r.mu.Unlock()
	if err := writeSidecar(r.full, meta); err != nil {
		log.Printf("recording %s: %v", r.rel, err)
	}
	if fi, err := os.Stat(r.full); err == nil {
		log.Printf("recording %s saved (%s)", r.rel, formatBytes(fi.Size()))
	}
	r.store.finished(r)
}

// recordingEntry is one recording as listed to admins. Meta is set for
// recordings with a sidecar, which is to say those guacweb made.
type recordingEntry struct {
	Path     string         `json:"path"`
	Size     int64          `json:"size"`
	Modified time.Time      `json:"modified"`
	Active   bool           `json:"active,omitempty"`
	Meta     *recordingMeta `json:"meta,omitempty"`
}

func isRecordingName(name string) bool {
	return !strings.HasPrefix(name, ".") &&
		(strings.HasSuffix(name, ".guac") || strings.HasSuffix(name, ".guac.gz"))
}

// scan walks the whole directory tree. usage counts recordings and their
// sidecars.
func (s *recordingStore) scan(withMeta bool) ([]recordingEntry, int64) {
	var entries []recordingEntry
	var usage int64
	sidecars := map[string]fs.FileInfo{}
	filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == s.dir {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(s.dir, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		switch {
		case isRecordingName(name):
			if info, err := d.Info(); err == nil {
				entries = append(entries, recordingEntry{Path: rel, Size: info.Size(), Modified: info.ModTime().UTC()})
				usage += info.Size()
			}
		case strings.HasSuffix(name, ".json") && isRecordingName(strings.TrimSuffix(name, ".json")):
			if info, err := d.Info(); err == nil {
				sidecars[strings.TrimSuffix(rel, ".json")] = info
				usage += info.Size()
			}
		}
		return nil
	})

	s.mu.Lock()
	active := make(map[string]*recording, len(s.active))
	for k, r := range s.active {
		active[k] = r
	}
	s.mu.Unlock()

	if withMeta {
		s.cacheMu.Lock()
		defer s.cacheMu.Unlock()
	}
	seen := map[string]bool{}
	for i := range entries {
		e := &entries[i]
		if r := active[e.Path]; r != nil {
			e.Active = true
			if withMeta {
				m := r.snapshot()
				e.Meta = &m
			}
			continue
		}
		info := sidecars[e.Path]
		if !withMeta || info == nil {
			continue
		}
		seen[e.Path] = true
		c, ok := s.metaCache[e.Path]
		if !ok || !c.mod.Equal(info.ModTime()) || c.size != info.Size() {
			c = sidecarCache{mod: info.ModTime(), size: info.Size(),
				meta: readSidecar(filepath.Join(s.dir, filepath.FromSlash(e.Path)) + ".json")}
			s.metaCache[e.Path] = c
		}
		e.Meta = c.meta
	}
	if withMeta {
		for k := range s.metaCache {
			if !seen[k] {
				delete(s.metaCache, k)
			}
		}
	}
	return entries, usage
}

// list returns every recording, newest first, and the bytes they use.
func (s *recordingStore) list() ([]recordingEntry, int64) {
	entries, usage := s.scan(true)
	when := func(e recordingEntry) time.Time {
		if e.Meta != nil && !e.Meta.Started.IsZero() {
			return e.Meta.Started
		}
		return e.Modified
	}
	sort.Slice(entries, func(i, j int) bool {
		if a, b := when(entries[i]), when(entries[j]); !a.Equal(b) {
			return a.After(b)
		}
		return entries[i].Path < entries[j].Path
	})
	return entries, usage
}

func (s *recordingStore) kickRotate() {
	if s.maxBytes <= 0 {
		return
	}
	go func() {
		if !s.rotateMu.TryLock() {
			return // one is running already
		}
		defer s.rotateMu.Unlock()
		s.rotate()
	}()
}

// rotate deletes the least recently written recordings until the directory
// fits in maxBytes. Recordings in progress are never deleted.
func (s *recordingStore) rotate() {
	if s.maxBytes <= 0 {
		return
	}
	entries, usage := s.scan(false)
	if usage <= s.maxBytes {
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Modified.Before(entries[j].Modified) })
	for _, e := range entries {
		if usage <= s.maxBytes {
			break
		}
		if e.Active {
			continue
		}
		freed, err := s.removeFiles(e.Path)
		if err != nil {
			log.Printf("rotate recording %s: %v", e.Path, err)
			continue
		}
		usage -= freed
		log.Printf("recording %s deleted: recordings exceeded %s", e.Path, formatBytes(s.maxBytes))
	}
	if usage > s.maxBytes {
		log.Printf("recordings use %s, over the %s limit, and the rest are still recording",
			formatBytes(usage), formatBytes(s.maxBytes))
	}
}

// removeFiles deletes a recording and its sidecar, and returns the bytes
// freed. rel must already be valid.
func (s *recordingStore) removeFiles(rel string) (int64, error) {
	full := filepath.Join(s.dir, filepath.FromSlash(rel))
	var freed int64
	if fi, err := os.Lstat(full); err == nil {
		freed += fi.Size()
	}
	if err := os.Remove(full); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	if fi, err := os.Lstat(full + ".json"); err == nil && fi.Mode().IsRegular() {
		if os.Remove(full+".json") == nil {
			freed += fi.Size()
		}
	}
	s.cacheMu.Lock()
	delete(s.metaCache, rel)
	s.cacheMu.Unlock()
	return freed, nil
}

// remove deletes one recording on an admin's request.
func (s *recordingStore) remove(rel string) error {
	rel, _, err := s.resolve(rel)
	if err != nil {
		return err
	}
	s.mu.Lock()
	_, active := s.active[rel]
	s.mu.Unlock()
	if active {
		return errRecordingActive
	}
	_, err = s.removeFiles(rel)
	return err
}

// resolve checks a slash-separated path from an admin and returns it with
// its path on disk. It must name a regular recording file under the
// directory, through real directories: no "..", no hidden parts, no
// symlinks.
func (s *recordingStore) resolve(rel string) (string, string, error) {
	if rel == "" || strings.ContainsAny(rel, "\\\x00") || !fs.ValidPath(rel) {
		return "", "", errBadRecordingPath
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if strings.HasPrefix(p, ".") {
			return "", "", errBadRecordingPath
		}
	}
	if !isRecordingName(parts[len(parts)-1]) {
		return "", "", errBadRecordingPath
	}
	full := s.dir
	for i, p := range parts {
		full = filepath.Join(full, p)
		fi, err := os.Lstat(full)
		if err != nil {
			return "", "", err
		}
		if last := i == len(parts)-1; last && !fi.Mode().IsRegular() || !last && !fi.IsDir() {
			return "", "", errBadRecordingPath
		}
	}
	return rel, full, nil
}

// gzipComplete says whether a .guac.gz is known to end with its gzip
// trailer: guacweb made it, and finished it.
func (s *recordingStore) gzipComplete(rel string) bool {
	s.mu.Lock()
	_, active := s.active[rel]
	s.mu.Unlock()
	if active || !strings.HasSuffix(rel, ".gz") {
		return false
	}
	m := readSidecar(filepath.Join(s.dir, filepath.FromSlash(rel)) + ".json")
	return m != nil && m.Ended != nil
}

// gzipISize reads the uncompressed length, mod 2^32, from a gzip trailer.
func gzipISize(f *os.File, size int64) (uint32, error) {
	if size < 18 {
		return 0, io.ErrUnexpectedEOF
	}
	var b [4]byte
	if _, err := f.ReadAt(b[:], size-4); err != nil {
		return 0, err
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, nil
}

// copyGunzip writes src decompressed. A stream cut short, which is what a
// recording in progress or one interrupted by a crash looks like, is copied
// as far as it goes.
func copyGunzip(dst io.Writer, src io.Reader) error {
	zr, err := gzip.NewReader(src)
	if err == io.EOF {
		return nil // nothing flushed yet
	}
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, zr)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return err
}

// writeRecordingsZip writes the given recordings as plain .guac files in one
// zip, keeping their folders.
func writeRecordingsZip(w io.Writer, rels, fulls []string) error {
	zw := zip.NewWriter(w)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestSpeed)
	})
	names := map[string]bool{}
	for i, rel := range rels {
		name := strings.TrimSuffix(rel, ".gz")
		for n := 2; names[name]; n++ {
			base := strings.TrimSuffix(strings.TrimSuffix(rel, ".gz"), ".guac")
			name = base + " (" + strconv.Itoa(n) + ").guac"
		}
		names[name] = true
		if err := addZipRecording(zw, name, fulls[i]); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
	}
	return zw.Close()
}

func addZipRecording(zw *zip.Writer, name, full string) error {
	f, err := os.Open(full)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	ew, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: fi.ModTime()})
	if err != nil {
		return err
	}
	if strings.HasSuffix(full, ".gz") {
		return copyGunzip(ew, f)
	}
	_, err = io.Copy(ew, f)
	return err
}

// recordingDownloadName is the file name a recording downloads as.
func recordingDownloadName(rel string, plain bool) string {
	name := path.Base(rel)
	if plain {
		name = strings.TrimSuffix(name, ".gz")
	}
	return name
}
