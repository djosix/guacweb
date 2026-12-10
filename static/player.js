/*
 * guacweb .guac player, shared by the pages that play recordings.
 *
 *   guacwebPlayer.Player        plays a recording: play/pause, seek bar,
 *                               skip back and forward, playback speed
 *   guacwebPlayer.exportMp4     renders a recording to H.264 MP4 in this
 *                               browser (WebCodecs), faster than real time
 *   guacwebPlayer.ExportDialog  options and progress around exportMp4
 *   guacwebPlayer.zipStore      bundles files into an uncompressed zip
 *   guacwebPlayer.tooltips      quick tooltips for elements with data-tip
 *
 * A source is {name, url} (fetched; the server sends plain .guac) or
 * {name, blob} (a local .guac or .guac.gz file, read in this browser).
 */
(function (root) {
  'use strict';

  const G = () => root.Guacamole;

  // ------------------------------------------------------------ helpers

  function fmtTime(ms) {
    const s = Math.max(0, Math.floor((ms || 0) / 1000));
    const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60, ss = s % 60;
    const p = (n) => String(n).padStart(2, '0');
    return h ? h + ':' + p(m) + ':' + p(ss) : m + ':' + p(ss);
  }

  function fmtBytes(n) {
    if (!(n >= 0)) return '';
    const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + ' ' + u[i];
  }

  function abortError() { return new DOMException('Aborted', 'AbortError'); }

  function saveBlob(blob, name) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }

  function baseName(path) { return String(path).split('/').pop(); }

  function mp4Name(path) {
    return String(path).replace(/\.guac(\.gz)?$/i, '') + '.mp4';
  }

  // Guacamole.Display draws at most one frame per animation frame while the
  // page has focus, so replaying ten minutes of a recording would take
  // minutes. Without focus it draws every finished frame at once. Seeking
  // and exporting need the latter, so pretend the page never has focus
  // while a player or an export is open.
  const fastRendering = {
    holders: 0,
    acquire() { if (this.holders++ === 0) document.hasFocus = () => false; },
    release() { if (this.holders > 0 && --this.holders === 0) delete document.hasFocus; },
  };

  // ------------------------------------------------------------ reading

  // What never draws. Besides being noise, these are where non-ASCII text
  // turns up (names, messages, clipboard, file names), and Guacamole's
  // SessionRecording counts characters but slices its Blob by bytes, so a
  // recording must stay ASCII to seek correctly.
  const SKIP = new Set(['ready', 'args', 'nop', 'ack', 'required', 'error', 'disconnect', 'log',
    'msg', 'name', 'filesystem', 'undefine', 'key']);
  // Streams that do not draw, and which argument opens them.
  const STREAMS = new Map([['audio', 0], ['clipboard', 0], ['file', 0], ['pipe', 0], ['argv', 0], ['body', 1]]);
  const NON_ASCII = /[^\x00-\x7f]/;

  function displayFilter() {
    const dropped = new Set();
    return function keep(op, args) {
      if (op === 'blob' || op === 'end') {
        if (!dropped.has(args[0])) return true;
        if (op === 'end') dropped.delete(args[0]);
        return false;
      }
      if (STREAMS.has(op)) { dropped.add(args[STREAMS.get(op)]); return false; }
      if (SKIP.has(op)) return false;
      for (let i = 0; i < args.length; i++) if (NON_ASCII.test(args[i])) return false;
      return true;
    };
  }

  async function openSource(src, signal) {
    if (src.blob) {
      const head = new Uint8Array(await src.blob.slice(0, 2).arrayBuffer());
      return { stream: src.blob.stream(), total: src.blob.size, gz: head[0] === 0x1f && head[1] === 0x8b };
    }
    const res = await fetch(src.url, { cache: 'no-store', credentials: 'same-origin', signal });
    if (!res.ok) {
      let msg = 'HTTP ' + res.status;
      try { const j = await res.json(); if (j && j.error) msg = j.error; } catch (_) {}
      throw new Error('Cannot load the recording: ' + msg);
    }
    // The server says how long the plain text is when it knows; with
    // Content-Encoding, Content-Length counts compressed bytes instead.
    const total = +res.headers.get('X-Guacweb-Length') ||
      (res.headers.get('Content-Encoding') ? 0 : +res.headers.get('Content-Length')) || null;
    return { stream: res.body, total, gz: false };
  }

  // readText calls onText with the recording's text, chunk by chunk, and
  // onProgress with bytes read so far and the total if known. A .guac.gz
  // cut short (still being written, or by a crash) plays as far as it goes.
  async function readText(src, onText, opts) {
    const { signal, onProgress } = opts || {};
    const { stream, total, gz } = await openSource(src, signal);
    let read = 0;
    let s = stream.pipeThrough(new TransformStream({
      transform(chunk, c) { read += chunk.byteLength; c.enqueue(chunk); },
    }));
    if (gz) s = s.pipeThrough(new DecompressionStream('gzip'));
    const reader = s.getReader();
    const dec = new TextDecoder();
    let got = false, truncated = false;
    try {
      for (;;) {
        if (signal && signal.aborted) throw abortError();
        let r;
        try {
          r = await reader.read();
        } catch (e) {
          if (gz && got && !(signal && signal.aborted)) { truncated = true; break; }
          throw e;
        }
        if (r.done) break;
        got = true;
        const text = dec.decode(r.value, { stream: true });
        if (text) await onText(text);
        if (onProgress) onProgress(read, total);
      }
      const rest = dec.decode();
      if (rest) await onText(rest);
    } finally {
      reader.cancel().catch(() => {});
    }
    return { truncated };
  }

  // readInstructions parses the recording and calls onBatch with the drawing
  // instructions of each chunk, as [opcode, args] pairs.
  async function readInstructions(src, onBatch, opts) {
    const parser = new (G().Parser)();
    const keep = displayFilter();
    let batch = [];
    parser.oninstruction = (op, args) => {
      if (keep(op, args)) batch.push([op, args.slice()]);
    };
    return readText(src, async (text) => {
      try {
        parser.receive(text);
      } catch (e) {
        throw new Error('Not a .guac recording (' + e.message + ')');
      }
      const b = batch;
      batch = [];
      if (b.length) await onBatch(b);
    }, opts);
  }

  // A stand-in tunnel for SessionRecording: its instructions are fed from
  // here instead of from a server. (SessionRecording's Blob source does not
  // work in guacamole-common-js 1.5.0.)
  function feedTunnel() {
    return {
      state: 0, uuid: null,
      connect() {}, disconnect() {}, sendMessage() {},
      oninstruction: null, onstatechange: null, onerror: null, onuuid: null,
    };
  }

  // ------------------------------------------------------------- player

  const ICONS = {
    play: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5v14l11-7z"/></svg>',
    pause: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 5h4v14H7zM13 5h4v14h-4z"/></svg>',
    back: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M11 6v12L2.5 12zM21 6v12l-8.5-6z"/></svg>',
    fwd: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 6v12l8.5-6zM3 6v12l8.5-6z"/></svg>',
  };
  const SPEEDS = [0.5, 1, 2, 4, 8, 16, 32];
  const SKIP_MS = 10000;

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  // ------------------------------------------------------------ tooltips

  // tooltips() gives every element with data-tip a quick tooltip, in place
  // of the browser's slow title one: up once the pointer rests a moment (at
  // once when it moves on to the next), on keyboard focus too, and gone on a
  // click, a scroll or Escape. With data-tip-clip it only shows while the
  // element's text is cut off. Calling it again does nothing.
  const TIP_WAIT = 200; // ms the pointer rests before a tooltip shows
  const TIP_WARM = 500; // ms after one hides during which the next shows at once
  let tipEl = null;

  function tooltips() {
    if (tipEl || typeof document === 'undefined' || !document.body) return;
    tipEl = el('div', 'gp-tip');
    tipEl.id = 'gp-tip';
    tipEl.setAttribute('role', 'tooltip');
    tipEl.hidden = true;
    document.body.appendChild(tipEl);
    let owner = null;   // whose tooltip shows
    let pending = null; // whose tooltip is about to
    let muted = null;   // clicked: none for it until the pointer leaves
    let timer = 0, hiddenAt = 0, pointerX = null;

    const cut = (n) => n.scrollWidth > n.clientWidth + 1;
    const textOf = (n) => {
      const text = n.isConnected ? n.getAttribute('data-tip') : '';
      if (!text) return '';
      if (n.hasAttribute('data-tip-clip') && !cut(n) && !Array.prototype.some.call(n.querySelectorAll('*'), cut)) return '';
      return text;
    };
    const tipped = (e) => (e.target && e.target.closest ? e.target.closest('[data-tip]') : null);

    // Above the element, or under it when there is no room; at the pointer
    // over a wide element, centred over a narrow one.
    const place = (byPointer) => {
      const r = owner.getBoundingClientRect();
      const w = tipEl.offsetWidth, h = tipEl.offsetHeight;
      const x = byPointer && pointerX !== null && r.width > 160 ? pointerX : r.left + r.width / 2;
      const left = Math.max(6, Math.min(x - w / 2, innerWidth - w - 6));
      let top = r.top - h - 6;
      if (top < 6) top = Math.min(r.bottom + 6, innerHeight - h - 6);
      tipEl.style.transform = 'translate(' + Math.round(left) + 'px, ' + Math.round(top) + 'px)';
    };

    function hide() {
      clearTimeout(timer);
      pending = null;
      if (!owner) return;
      if (owner.getAttribute('aria-describedby') === tipEl.id) owner.removeAttribute('aria-describedby');
      owner = null;
      hiddenAt = Date.now();
      tipEl.hidden = true;
    }

    function show(n, byPointer) {
      const text = textOf(n);
      hide();
      if (!text) return;
      owner = n;
      tipEl.textContent = text;
      tipEl.hidden = false;
      place(byPointer);
      if (n.getAttribute('aria-label') !== text && !n.hasAttribute('aria-describedby')) {
        n.setAttribute('aria-describedby', tipEl.id);
      }
    }

    document.addEventListener('pointerover', (e) => {
      if (e.pointerType === 'touch') return;
      pointerX = e.clientX;
      const n = tipped(e);
      if (n === owner || n === pending || (n && n === muted)) return;
      hide();
      if (!n) return;
      pending = n;
      timer = setTimeout(() => show(n, true), Date.now() - hiddenAt < TIP_WARM ? 0 : TIP_WAIT);
    });
    document.addEventListener('pointermove', (e) => {
      pointerX = e.clientX;
      if (owner && !owner.isConnected) hide();
    }, { passive: true });
    document.addEventListener('pointerout', (e) => {
      const n = tipped(e);
      if (!n || (e.relatedTarget && n.contains(e.relatedTarget))) return;
      if (n === muted) muted = null;
      if (n === owner || n === pending) hide();
    });
    document.addEventListener('pointerdown', (e) => {
      muted = tipped(e);
      hide();
    }, true);
    document.addEventListener('focusin', (e) => {
      const n = tipped(e);
      if (n && n !== owner && e.target.matches(':focus-visible')) show(n, false);
    });
    document.addEventListener('focusout', (e) => {
      if (owner && owner.contains(e.target)) hide();
    });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); }, true);
    window.addEventListener('scroll', hide, true);
    window.addEventListener('resize', hide);
    window.addEventListener('blur', hide);
  }

  class Player {
    constructor(container) {
      tooltips();
      this.root = el('div', 'gp');
      this.stage = el('div', 'gp-stage');
      const center = el('div', 'gp-center'), middle = el('div', 'gp-middle');
      this.holder = el('div', 'gp-display');
      middle.appendChild(this.holder);
      center.appendChild(middle);
      this.statusEl = el('div', 'gp-status');
      this.stage.append(center, this.statusEl);

      const bar = el('div', 'gp-bar');
      const btn = (key, label) => {
        const b = el('button', 'gp-btn');
        b.type = 'button';
        b.dataset.tip = label;
        b.setAttribute('aria-label', label);
        b.innerHTML = ICONS[key];
        return b;
      };
      this.backBtn = btn('back', 'Back 10 s (←)');
      this.playBtn = btn('play', 'Play (Space)');
      this.fwdBtn = btn('fwd', 'Forward 10 s (→)');
      this.timeEl = el('span', 'gp-time', '0:00 / 0:00');
      this.seekEl = el('input', 'gp-seek');
      this.seekEl.type = 'range';
      this.seekEl.min = '0';
      this.seekEl.max = '0';
      this.seekEl.step = 'any';
      this.seekEl.value = '0';
      this.seekEl.setAttribute('aria-label', 'Position');
      this.speedEl = el('select', 'gp-speed');
      this.speedEl.dataset.tip = 'Playback speed';
      this.speedEl.setAttribute('aria-label', 'Playback speed');
      for (const s of SPEEDS) {
        const o = el('option', '', s + '×');
        o.value = String(s);
        if (s === 1) o.selected = true;
        this.speedEl.appendChild(o);
      }
      bar.append(this.backBtn, this.playBtn, this.fwdBtn, this.timeEl, this.seekEl, this.speedEl);
      this.root.append(this.stage, bar);
      container.appendChild(this.root);

      this.rec = null;
      this.duration = 0;
      this.position = 0;
      this.playing = false;
      this.speed = 1;
      this.seeking = false;
      this.wanted = null;
      this.dragging = false;
      this.loadAbort = null;
      this.raf = 0;
      this.onstate = null;

      this.playBtn.addEventListener('click', () => this.toggle());
      this.backBtn.addEventListener('click', () => this.skip(-SKIP_MS));
      this.fwdBtn.addEventListener('click', () => this.skip(SKIP_MS));
      this.speedEl.addEventListener('change', () => this.setSpeed(+this.speedEl.value));
      this.seekEl.addEventListener('input', () => {
        this.dragging = true;
        this.seekTo(+this.seekEl.value);
      });
      this.seekEl.addEventListener('change', () => { this.dragging = false; });
      this.stage.addEventListener('click', () => this.toggle());
      this.resizeObserver = new ResizeObserver(() => this.fit());
      this.resizeObserver.observe(this.stage);
      this.onVisibility = () => { if (document.hidden) this.pause(); };
      document.addEventListener('visibilitychange', this.onVisibility);
      this.setStatus('');
      this.update();
    }

    setStatus(text, isError) {
      this.statusEl.textContent = text || '';
      this.statusEl.hidden = !text;
      this.statusEl.classList.toggle('error', !!isError);
    }

    // load reads a whole recording, then shows its first frame.
    async load(src) {
      this.unload();
      const abort = this.loadAbort = new AbortController();
      fastRendering.acquire();
      this.holdsRendering = true;
      this.setStatus('Loading…');
      const tunnel = feedTunnel();
      const rec = new (G().SessionRecording)(tunnel);
      const display = rec.getDisplay();
      this.holder.appendChild(display.getElement());
      display.onresize = () => this.fit();
      this.display = display;
      let frames = 0;
      const parser = new (G().Parser)();
      const keep = displayFilter();
      parser.oninstruction = (op, args) => {
        if (!keep(op, args)) return;
        if (op === 'sync') frames++;
        tunnel.oninstruction(op, args);
      };
      let result;
      try {
        result = await readText(src, (text) => {
          try {
            parser.receive(text);
          } catch (e) {
            throw new Error('Not a .guac recording (' + e.message + ')');
          }
        }, {
          signal: abort.signal,
          onProgress: (done, total) => {
            this.setStatus('Loading… ' + (total ? Math.min(99, Math.floor(done / total * 100)) + '%' : fmtBytes(done)));
          },
        });
      } catch (e) {
        if (abort.signal.aborted) return;
        this.setStatus(e.message || String(e), true);
        throw e;
      }
      if (abort.signal.aborted) return;
      this.loadAbort = null;
      tunnel.onstatechange(G().Tunnel.State.CLOSED); // SessionRecording's onload: all frames indexed
      this.rec = rec;
      this.frames = frames;
      this.truncated = result.truncated;
      this.duration = rec.getDuration();
      this.position = 0;
      this.seekEl.max = String(this.duration);
      if (!frames) {
        this.setStatus('This recording has nothing to show.', true);
        this.update();
        return;
      }
      this.setStatus('');
      await new Promise((resolve) => { this.afterSeek = resolve; this.seekTo(0); });
      this.update();
    }

    unload() {
      this.pause();
      if (this.loadAbort) { this.loadAbort.abort(); this.loadAbort = null; }
      if (this.rec) { this.rec.abort(); this.rec = null; }
      if (this.display) {
        const e = this.display.getElement();
        if (e.parentNode) e.parentNode.removeChild(e);
        this.display = null;
      }
      if (this.holdsRendering) { this.holdsRendering = false; fastRendering.release(); }
      this.duration = 0;
      this.position = 0;
      this.wanted = null;
      this.seeking = false;
      this.update();
    }

    destroy() {
      this.unload();
      this.resizeObserver.disconnect();
      document.removeEventListener('visibilitychange', this.onVisibility);
      this.root.remove();
    }

    ready() { return !!this.rec && this.frames > 0; }

    // seekTo shows the recording at ms. Seeks queue up: while one runs,
    // only the latest request is kept.
    seekTo(ms) {
      if (!this.ready()) return;
      ms = Math.max(0, Math.min(this.duration, ms));
      this.position = ms;
      if (this.playing) { this.anchorPos = ms; this.anchorTime = performance.now(); }
      this.wanted = ms;
      if (!this.seeking) this.runSeek();
      this.update();
    }

    runSeek() {
      const ms = this.wanted;
      this.wanted = null;
      this.seeking = true;
      const rec = this.rec;
      rec.seek(ms, () => {
        if (rec !== this.rec) return;
        this.seeking = false;
        if (this.wanted !== null) { this.runSeek(); return; }
        if (this.afterSeek) { const f = this.afterSeek; this.afterSeek = null; f(); }
      });
    }

    skip(delta) { this.seekTo(this.position + delta); }

    play() {
      if (!this.ready() || this.playing) return;
      if (this.position >= this.duration) this.seekTo(0);
      this.playing = true;
      this.anchorPos = this.position;
      this.anchorTime = performance.now();
      this.update();
      const tick = () => {
        if (!this.playing) return;
        const pos = Math.min(this.duration, this.anchorPos + (performance.now() - this.anchorTime) * this.speed);
        this.position = pos;
        this.wanted = pos;
        if (!this.seeking) this.runSeek();
        this.update();
        if (pos >= this.duration) { this.pause(); return; }
        this.raf = requestAnimationFrame(tick);
      };
      this.raf = requestAnimationFrame(tick);
    }

    pause() {
      if (!this.playing) return;
      this.playing = false;
      cancelAnimationFrame(this.raf);
      this.update();
    }

    toggle() { if (this.playing) this.pause(); else this.play(); }

    setSpeed(s) {
      if (this.playing) { this.anchorPos = this.position; this.anchorTime = performance.now(); }
      this.speed = s;
      this.speedEl.value = String(s);
    }

    // handleKey runs the player's shortcuts; it returns true if it used e.
    handleKey(e) {
      if (e.altKey || e.ctrlKey || e.metaKey) return false;
      const t = e.target;
      if (t && (t.tagName === 'INPUT' && t.type !== 'range' || t.tagName === 'SELECT' || t.tagName === 'TEXTAREA')) return false;
      const step = e.shiftKey ? 6 * SKIP_MS : SKIP_MS;
      switch (e.key.length === 1 ? e.key.toLowerCase() : e.key) {
        case ' ': case 'k': this.toggle(); break;
        case 'ArrowLeft': case 'j': this.skip(-step); break;
        case 'ArrowRight': case 'l': this.skip(step); break;
        case 'Home': this.seekTo(0); break;
        case 'End': this.seekTo(this.duration); break;
        case '>': case '.': this.stepSpeed(1); break;
        case '<': case ',': this.stepSpeed(-1); break;
        default: return false;
      }
      e.preventDefault();
      return true;
    }

    stepSpeed(dir) {
      const i = SPEEDS.indexOf(this.speed);
      const j = Math.max(0, Math.min(SPEEDS.length - 1, (i < 0 ? 1 : i) + dir));
      this.setSpeed(SPEEDS[j]);
    }

    update() {
      const ok = this.ready();
      this.playBtn.innerHTML = this.playing ? ICONS.pause : ICONS.play;
      const label = this.playing ? 'Pause (Space)' : 'Play (Space)';
      if (this.playBtn.dataset.tip !== label) {
        this.playBtn.dataset.tip = label;
        this.playBtn.setAttribute('aria-label', label);
      }
      for (const b of [this.playBtn, this.backBtn, this.fwdBtn, this.seekEl, this.speedEl]) b.disabled = !ok;
      this.timeEl.textContent = fmtTime(this.position) + ' / ' + fmtTime(this.duration);
      if (!this.dragging) this.seekEl.value = String(this.position);
      const pct = this.duration ? this.position / this.duration * 100 : 0;
      this.seekEl.style.setProperty('--gp-fill', pct + '%');
      if (this.onstate) this.onstate(this);
    }

    fit() {
      if (!this.display) return;
      const w = this.display.getWidth(), h = this.display.getHeight();
      const bw = this.stage.clientWidth, bh = this.stage.clientHeight;
      if (!w || !h || !bw || !bh) return;
      this.display.scale(Math.min(bw / w, bh / h));
    }
  }

  // ---------------------------------------------------------------- mp4

  // Byte builder: big-endian for MP4, little-endian for zip.
  class Bytes {
    constructor(little) { this.little = !!little; this.parts = []; this.length = 0; }
    raw(b) { this.parts.push(b); this.length += b.length; return this; }
    int(v, n) {
      const b = new Uint8Array(n), d = new DataView(b.buffer);
      if (n === 1) d.setUint8(0, v);
      else if (n === 2) d.setUint16(0, v, this.little);
      else d.setUint32(0, v >>> 0, this.little);
      return this.raw(b);
    }
    u8(v) { return this.int(v, 1); }
    u16(v) { return this.int(v, 2); }
    u24(v) { return this.u8((v >>> 16) & 255).u16(v & 0xffff); }
    u32(v) { return this.int(v, 4); }
    u64(v) {
      const hi = Math.floor(v / 4294967296), lo = v % 4294967296;
      return this.little ? this.u32(lo).u32(hi) : this.u32(hi).u32(lo);
    }
    u32s(list) {
      const b = new Uint8Array(list.length * 4), d = new DataView(b.buffer);
      for (let i = 0; i < list.length; i++) d.setUint32(i * 4, list[i] >>> 0, this.little);
      return this.raw(b);
    }
    str(s) { return this.raw(Uint8Array.from(s, (c) => c.charCodeAt(0))); }
    zeros(n) { return this.raw(new Uint8Array(n)); }
    bytes() {
      const out = new Uint8Array(this.length);
      let o = 0;
      for (const p of this.parts) { out.set(p, o); o += p.length; }
      return out;
    }
  }

  function box(type, build) {
    const b = new Bytes();
    if (build) build(b);
    const body = b.bytes();
    return new Bytes().u32(body.length + 8).str(type).raw(body).bytes();
  }

  function fullBox(type, version, flags, build) {
    return box(type, (b) => { b.u8(version).u24(flags); if (build) build(b); });
  }

  const MATRIX = [0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000];

  // muxMp4 wraps H.264 samples (AVC format, avcC from the encoder) in an
  // MP4 file with the index up front, so players can start right away.
  // Samples are {time, key, data}, time in timescale units, in decode
  // order (no B-frames). end is when the last sample stops showing.
  function muxMp4(o) {
    const { width, height, avcC, samples, timescale, end } = o;
    const n = samples.length;
    if (!n) throw new Error('no video frames');
    const durations = new Array(n);
    for (let i = 0; i < n; i++) {
      const next = i + 1 < n ? samples[i + 1].time : end;
      durations[i] = Math.max(1, next - samples[i].time);
    }
    const mediaDur = samples[n - 1].time - samples[0].time + durations[n - 1];
    const movieDur = Math.round(mediaDur * 1000 / timescale);
    const v1 = mediaDur > 0xffffffff || movieDur > 0xffffffff ? 1 : 0;
    const times = (b, ts, dur) => v1 ? b.u64(0).u64(0).u32(ts).u64(dur) : b.u32(0).u32(0).u32(ts).u32(dur);

    const stts = [];
    for (const d of durations) {
      const last = stts[stts.length - 1];
      if (last && last[1] === d) last[0]++; else stts.push([1, d]);
    }
    const keys = [];
    samples.forEach((s, i) => { if (s.key) keys.push(i + 1); });
    const sizes = samples.map((s) => s.data.length);
    const name = 'guacweb';

    const stbl = box('stbl', (b) => b
      .raw(fullBox('stsd', 0, 0, (d) => d.u32(1).raw(box('avc1', (a) => a
        .zeros(6).u16(1).u16(0).u16(0).zeros(12)
        .u16(width).u16(height).u32(0x00480000).u32(0x00480000).u32(0).u16(1)
        .u8(name.length).str(name).zeros(31 - name.length)
        .u16(0x18).u16(0xffff)
        .raw(box('avcC', (c) => c.raw(avcC)))
        .raw(box('pasp', (c) => c.u32(1).u32(1)))))))
      .raw(fullBox('stts', 0, 0, (d) => { d.u32(stts.length); for (const [c, dl] of stts) d.u32(c).u32(dl); }))
      .raw(fullBox('stss', 0, 0, (d) => d.u32(keys.length).u32s(keys)))
      .raw(fullBox('stsc', 0, 0, (d) => d.u32(1).u32(1).u32(n).u32(1)))
      .raw(fullBox('stsz', 0, 0, (d) => d.u32(0).u32(n).u32s(sizes)))
      // One chunk holds every sample; its offset is patched in below and
      // must stay the last field of moov.
      .raw(fullBox('stco', 0, 0, (d) => d.u32(1).u32(0))));

    const moov = box('moov', (m) => m
      .raw(fullBox('mvhd', v1, 0, (b) => {
        times(b, 1000, movieDur);
        b.u32(0x10000).u16(0x100).zeros(10).u32s(MATRIX).zeros(24).u32(2);
      }))
      .raw(box('trak', (t) => t
        .raw(fullBox('tkhd', v1, 3, (b) => {
          if (v1) b.u64(0).u64(0).u32(1).u32(0).u64(movieDur);
          else b.u32(0).u32(0).u32(1).u32(0).u32(movieDur);
          b.zeros(8).u16(0).u16(0).u16(0).u16(0).u32s(MATRIX).u32(width * 65536).u32(height * 65536);
        }))
        .raw(box('mdia', (md) => md
          .raw(fullBox('mdhd', v1, 0, (b) => { times(b, timescale, mediaDur); b.u16(0x55c4).u16(0); }))
          .raw(fullBox('hdlr', 0, 0, (b) => b.u32(0).str('vide').zeros(12).str('VideoHandler').u8(0)))
          .raw(box('minf', (mi) => mi
            .raw(fullBox('vmhd', 0, 1, (b) => b.u16(0).u16(0).u16(0).u16(0)))
            .raw(box('dinf', (b) => b.raw(fullBox('dref', 0, 0, (d) => d.u32(1).raw(fullBox('url ', 0, 1))))))
            .raw(stbl))))))));

    const ftyp = box('ftyp', (b) => b.str('isom').u32(0x200).str('isom').str('iso2').str('avc1').str('mp41'));
    let dataLen = 0;
    for (const s of samples) dataLen += s.data.length;
    const mdat = dataLen + 8 <= 0xffffffff
      ? new Bytes().u32(dataLen + 8).str('mdat').bytes()
      : new Bytes().u32(1).str('mdat').u64(dataLen + 16).bytes();
    new DataView(moov.buffer).setUint32(moov.length - 4, ftyp.length + moov.length + mdat.length);
    return new Blob([ftyp, moov, mdat, ...samples.map((s) => s.data)], { type: 'video/mp4' });
  }

  // ---------------------------------------------------------------- zip

  let crcTable = null;
  function crc32(buf, crc) {
    if (!crcTable) {
      crcTable = new Uint32Array(256);
      for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        crcTable[n] = c >>> 0;
      }
    }
    crc = (crc || 0) ^ 0xffffffff;
    for (let i = 0; i < buf.length; i++) crc = crcTable[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
  }

  // zipStore bundles [{name, blob, date}] into a zip without compressing
  // (MP4s do not shrink). Names may contain folders.
  async function zipStore(files) {
    const enc = new TextEncoder();
    const parts = [], central = [];
    let offset = 0;
    for (const f of files) {
      const data = new Uint8Array(await f.blob.arrayBuffer());
      const name = enc.encode(f.name);
      const d = f.date || new Date();
      const time = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
      const date = (Math.max(0, d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
      const crc = crc32(data);
      const local = new Bytes(true).u32(0x04034b50).u16(20).u16(0x0800).u16(0).u16(time).u16(date)
        .u32(crc).u32(data.length).u32(data.length).u16(name.length).u16(0).raw(name).bytes();
      central.push(new Bytes(true).u32(0x02014b50).u16(20).u16(20).u16(0x0800).u16(0).u16(time).u16(date)
        .u32(crc).u32(data.length).u32(data.length).u16(name.length).u16(0).u16(0).u16(0).u16(0).u32(0)
        .u32(offset).raw(name).bytes());
      parts.push(local, data);
      offset += local.length + data.length;
      if (offset > 0xffffffff || files.length > 0xffff) throw new Error('Too much for one zip; download fewer at a time.');
    }
    let cdSize = 0;
    for (const c of central) cdSize += c.length;
    const eocd = new Bytes(true).u32(0x06054b50).u16(0).u16(0).u16(files.length).u16(files.length)
      .u32(cdSize).u32(offset).u16(0).bytes();
    return new Blob([...parts, ...central, eocd], { type: 'application/zip' });
  }

  // ------------------------------------------------------------- export

  const QUALITY = {
    high: { qp: 23, bpp: 2.0 },
    medium: { qp: 28, bpp: 1.0 },
    small: { qp: 33, bpp: 0.5 },
  };
  const FRAME_RATES = [5, 10, 15, 24, 30]; // each divides the 90 kHz timescale
  const TIMESCALE = 90000;
  const KEY_EVERY_S = 10;

  function canExport() {
    return typeof root.VideoEncoder === 'function' && typeof root.VideoFrame === 'function';
  }

  // H.264 level for a frame size and rate: [level_idc, max macroblocks per
  // frame, max macroblocks per second].
  const LEVELS = [[0x1f, 3600, 108000], [0x20, 5120, 216000], [0x28, 8192, 245760], [0x2a, 8704, 522240],
    [0x32, 22080, 589824], [0x33, 36864, 983040], [0x34, 36864, 2073600], [0x3c, 139264, 4177920]];

  async function pickEncoder(width, height, fps, quality, baselineOnly) {
    const mbs = Math.ceil(width / 16) * Math.ceil(height / 16);
    const level = (LEVELS.find((l) => mbs <= l[1] && mbs * fps <= l[2]) || LEVELS[LEVELS.length - 1])[0];
    const hex = (v) => v.toString(16).toUpperCase().padStart(2, '0');
    // High, Main, then Constrained Baseline: the first the browser has.
    const profiles = baselineOnly ? ['42E0'] : ['6400', '4D00', '42E0'];
    const q = QUALITY[quality] || QUALITY.medium;
    for (const p of profiles) {
      for (const mode of ['quantizer', 'variable']) {
        const config = {
          codec: 'avc1.' + p + hex(level), width, height, framerate: fps,
          bitrateMode: mode, latencyMode: 'quality', avc: { format: 'avc' },
        };
        if (mode === 'variable') config.bitrate = Math.round(width * height * q.bpp);
        try {
          const r = await root.VideoEncoder.isConfigSupported(config);
          if (r && r.supported) {
            return {
              config,
              options: mode === 'quantizer'
                ? (key) => ({ keyFrame: key, avc: { quantizer: q.qp } })
                : (key) => ({ keyFrame: key }),
            };
          }
        } catch (_) { /* unknown option or codec: try the next */ }
      }
    }
    return null;
  }

  // scanSize finds the largest screen a recording uses, without drawing it.
  async function scanSize(src, opts) {
    let w = 0, h = 0, tail = '';
    const re = /4\.size,1\.0,\d+\.(\d+),\d+\.(\d+);/g;
    await readText(src, (text) => {
      const s = tail + text;
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(s))) { w = Math.max(w, +m[1]); h = Math.max(h, +m[2]); }
      tail = s.slice(-48);
    }, opts);
    return { width: w, height: h };
  }

  function drawLayer(ctx, layer, x, y) {
    if (!(layer.width > 0 && layer.height > 0)) return;
    const a = ctx.globalAlpha;
    ctx.globalAlpha = a * (layer.alpha === undefined ? 255 : layer.alpha) / 255;
    ctx.drawImage(layer.getCanvas(), 0, 0, layer.width, layer.height, x, y, layer.width, layer.height);
    const kids = [];
    for (const k in layer.children) kids.push(layer.children[k]);
    kids.sort((p, q) => p.z - q.z);
    for (const c of kids) drawLayer(ctx, c, x + c.x, y + c.y);
    ctx.globalAlpha = a;
  }

  // composite draws the display, pointer included, into a W×H canvas,
  // letterboxed if the screen is another size.
  function composite(display, ctx, W, H) {
    const top = display.getDefaultLayer();
    const dw = top.width, dh = top.height;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.globalAlpha = 1;
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, W, H);
    if (!dw || !dh) return;
    if (dw !== W || dh !== H) {
      const s = Math.min(W / dw, H / dh);
      ctx.setTransform(s, 0, 0, s, Math.round((W - dw * s) / 2), Math.round((H - dh * s) / 2));
    }
    drawLayer(ctx, top, 0, 0);
    const cur = display.getCursorLayer();
    if (cur.getElement().parentNode && cur.width > 0 && cur.height > 0) {
      ctx.drawImage(cur.getCanvas(), 0, 0, cur.width, cur.height, cur.x, cur.y, cur.width, cur.height);
    }
    ctx.setTransform(1, 0, 0, 1, 0, 0);
  }

  class ReorderError extends Error {}

  function waitDequeue(enc) {
    return new Promise((resolve) => {
      const t = setTimeout(resolve, 250);
      if ('ondequeue' in enc) enc.addEventListener('dequeue', () => { clearTimeout(t); resolve(); }, { once: true });
    });
  }

  // exportMp4 replays a recording off screen and encodes what it shows. The
  // video is variable frame rate: a frame is encoded only when the screen
  // changed, at most fps times a second, so idle stretches cost nothing.
  // Resolves to an MP4 Blob.
  async function exportMp4(src, opts) {
    opts = opts || {};
    if (!canExport()) throw new Error('This browser cannot encode video (no WebCodecs). Use a recent Chrome, Edge, Safari or Firefox.');
    const fps = FRAME_RATES.includes(+opts.fps) ? +opts.fps : 15;
    const progress = opts.onProgress || (() => {});
    let width = opts.width | 0, height = opts.height | 0;
    if (!width || !height) {
      progress(0, 'Measuring');
      ({ width, height } = await scanSize(src, {
        signal: opts.signal,
        onProgress: (d, t) => progress(t ? d / t * 0.1 : 0, 'Measuring'),
      }));
    }
    if (!width || !height) throw new Error('The recording never sets a screen size.');
    // H.264 wants even sizes; keep within what encoders take.
    const s = Math.min(1, 4096 / Math.max(width, height));
    const W = Math.max(2, Math.floor(width * s / 2) * 2), H = Math.max(2, Math.floor(height * s / 2) * 2);
    let enc = await pickEncoder(W, H, fps, opts.quality);
    if (!enc) throw new Error('This browser cannot encode H.264 at ' + W + '×' + H + '.');
    fastRendering.acquire();
    try {
      try {
        return await encodeRecording(src, opts, enc, W, H, fps, progress);
      } catch (e) {
        if (!(e instanceof ReorderError)) throw e;
        enc = await pickEncoder(W, H, fps, opts.quality, true);
        if (!enc) throw new Error('This browser cannot encode H.264 without B-frames.');
        return await encodeRecording(src, opts, enc, W, H, fps, progress);
      }
    } finally {
      fastRendering.release();
    }
  }

  async function encodeRecording(src, opts, enc, W, H, fps, progress) {
    const Guac = G();
    const canvas = document.createElement('canvas');
    canvas.width = W;
    canvas.height = H;
    const ctx = canvas.getContext('2d', { alpha: false });
    const tunnel = new Guac.SessionRecording._PlaybackTunnel();
    const client = new Guac.Client(tunnel);
    client.connect();
    const display = client.getDisplay();
    display.showCursor(false);

    const chunks = [];
    let avcC = null, lastTs = -1, encError = null, reordered = false;
    const encoder = new root.VideoEncoder({
      output(chunk, meta) {
        if (meta && meta.decoderConfig && meta.decoderConfig.description) {
          const d = meta.decoderConfig.description;
          avcC = new Uint8Array(ArrayBuffer.isView(d) ? d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength) : d.slice(0));
        }
        if (chunk.timestamp < lastTs) reordered = true;
        lastTs = chunk.timestamp;
        const data = new Uint8Array(chunk.byteLength);
        chunk.copyTo(data);
        chunks.push({ ts: chunk.timestamp, key: chunk.type === 'key', data });
      },
      error(e) { encError = e; },
    });
    encoder.configure(enc.config);

    const tickMs = 1000 / fps;
    const keyEvery = fps * KEY_EVERY_S;
    let t0 = null, pendingK = null, lastK = null, lastKeyK = -Infinity, frame = [];

    // Encode what the display shows as the frame at tick k.
    const capture = async (k) => {
      if (opts.signal && opts.signal.aborted) throw abortError();
      if (encError) throw encError;
      await new Promise((resolve) => display.flush(resolve));
      composite(display, ctx, W, H);
      const vf = new root.VideoFrame(canvas, { timestamp: Math.round(k * 1e6 / fps) });
      const key = k - lastKeyK >= keyEvery;
      if (key) lastKeyK = k;
      try {
        encoder.encode(vf, enc.options(key));
      } finally {
        vf.close();
      }
      lastK = k;
      while (encoder.encodeQueueSize > 3) await waitDequeue(encoder);
    };

    try {
      await readInstructions(src, async (batch) => {
        for (const [op, args] of batch) {
          if (op !== 'sync') { frame.push([op, args]); continue; }
          const ts = parseInt(args[0], 10);
          if (!(ts >= 0)) continue;
          if (t0 === null) t0 = ts;
          const rel = Math.max(0, ts - t0);
          // The state on screen lasts until this frame. If an output tick
          // falls before then, it shows that state: capture it now, before
          // this frame draws over it.
          if (pendingK !== null && pendingK * tickMs < rel) await capture(pendingK);
          for (const [o, a] of frame) tunnel.receiveInstruction(o, a);
          tunnel.receiveInstruction('sync', args);
          frame = [];
          pendingK = Math.max(lastK === null ? 0 : lastK + 1, Math.ceil(rel / tickMs - 1e-9));
        }
      }, {
        signal: opts.signal,
        onProgress: (d, t) => progress(t ? 0.1 + d / t * 0.85 : 0, 'Converting'),
      });
      if (pendingK === null) throw new Error('The recording has nothing to show.');
      await capture(pendingK);
      progress(0.97, 'Finishing');
      await encoder.flush();
      if (encError) throw encError;
    } finally {
      if (encoder.state !== 'closed') encoder.close();
      client.disconnect();
    }
    if (reordered) throw new ReorderError('B-frames');
    if (!avcC) throw new Error('The encoder gave no H.264 configuration.');
    const unit = TIMESCALE / fps;
    const samples = chunks.map((c) => ({ time: Math.round(c.ts * fps / 1e6) * unit, key: c.key, data: c.data }));
    const first = samples[0].time;
    for (const smp of samples) smp.time -= first;
    const blob = muxMp4({
      width: W, height: H, avcC, samples, timescale: TIMESCALE, end: (lastK + 1) * unit - first,
    });
    progress(1, 'Done');
    return blob;
  }

  // ------------------------------------------------------- export dialog

  // ExportDialog asks for a frame rate and quality, converts each item in
  // turn, and saves one .mp4, or a zip of them for several.
  // items: [{name (path, for the file name), source, width, height}]
  class ExportDialog {
    constructor(items, opts) {
      this.items = items;
      this.opts = opts || {};
      this.abort = null;
      const back = this.el = el('div', 'gp-modal-back');
      const box = el('div', 'gp-modal');
      box.setAttribute('role', 'dialog');
      box.setAttribute('aria-modal', 'true');
      const title = el('h2', '', 'Convert to MP4');
      const what = el('p', 'gp-muted', items.length === 1 ? baseName(items[0].name) : items.length + ' recordings, saved as one zip');
      const row = el('div', 'gp-row');
      const fpsLabel = el('label', '', 'Frame rate ');
      this.fpsEl = el('select');
      for (const f of FRAME_RATES) {
        const o = el('option', '', f + ' fps');
        o.value = String(f);
        if (f === 15) o.selected = true;
        this.fpsEl.appendChild(o);
      }
      fpsLabel.appendChild(this.fpsEl);
      const qLabel = el('label', '', 'Quality ');
      this.qEl = el('select');
      for (const [k, t] of [['high', 'High'], ['medium', 'Medium'], ['small', 'Smaller file']]) {
        const o = el('option', '', t);
        o.value = k;
        if (k === 'medium') o.selected = true;
        this.qEl.appendChild(o);
      }
      qLabel.appendChild(this.qEl);
      row.append(fpsLabel, qLabel);
      const note = el('p', 'gp-muted', 'H.264, encoded by this browser. Frames are only encoded when the screen changes, so idle time costs almost nothing.');
      this.bar = el('div', 'gp-progress');
      this.fill = el('div');
      this.bar.appendChild(this.fill);
      this.bar.hidden = true;
      this.msg = el('p', 'gp-msg');
      const actions = el('div', 'gp-actions');
      this.cancelBtn = el('button', 'gp-ghost', 'Cancel');
      this.cancelBtn.type = 'button';
      this.startBtn = el('button', '', 'Convert');
      this.startBtn.type = 'button';
      actions.append(this.cancelBtn, this.startBtn);
      box.append(title, what, row, note, this.bar, this.msg, actions);
      back.appendChild(box);
      this.cancelBtn.addEventListener('click', () => this.close());
      this.startBtn.addEventListener('click', () => this.start());
      this.onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); this.close(); } };
      if (!canExport()) {
        this.msg.textContent = 'This browser cannot encode video (no WebCodecs). Use a recent Chrome, Edge, Safari or Firefox, or download the .guac instead.';
        this.msg.className = 'gp-msg error';
        this.startBtn.disabled = true;
      }
    }

    open() {
      document.body.appendChild(this.el);
      document.addEventListener('keydown', this.onKey, true);
      this.startBtn.focus();
      return this;
    }

    close() {
      if (this.abort) this.abort.abort();
      document.removeEventListener('keydown', this.onKey, true);
      this.el.remove();
      if (this.opts.onclose) this.opts.onclose();
    }

    async start() {
      const abort = this.abort = new AbortController();
      this.startBtn.disabled = this.fpsEl.disabled = this.qEl.disabled = true;
      this.bar.hidden = false;
      this.msg.className = 'gp-msg';
      const n = this.items.length;
      const done = [], failed = [];
      for (let i = 0; i < n && !abort.signal.aborted; i++) {
        const it = this.items[i];
        const label = (n > 1 ? (i + 1) + ' of ' + n + ' · ' : '') + baseName(it.name);
        try {
          const blob = await exportMp4(it.source, {
            fps: +this.fpsEl.value, quality: this.qEl.value, width: it.width, height: it.height,
            signal: abort.signal,
            onProgress: (p, phase) => {
              this.fill.style.width = ((i + Math.min(1, p)) / n * 100).toFixed(1) + '%';
              this.msg.textContent = label + ' · ' + phase + ' ' + Math.floor(p * 100) + '%';
            },
          });
          done.push({ name: mp4Name(it.name), blob, date: it.date });
        } catch (e) {
          if (abort.signal.aborted) return;
          failed.push(baseName(it.name) + ': ' + (e.message || e));
        }
      }
      if (abort.signal.aborted) return;
      this.abort = null;
      if (done.length === 1 && n === 1) saveBlob(done[0].blob, baseName(done[0].name));
      else if (done.length) saveBlob(await zipStore(done), this.opts.zipName || 'guacweb-recordings-mp4.zip');
      this.fill.style.width = '100%';
      let text = done.length ? 'Saved ' + done.length + (done.length === 1 ? ' video' : ' videos') +
        ' (' + fmtBytes(done.reduce((a, d) => a + d.blob.size, 0)) + ').' : '';
      if (failed.length) text += (text ? ' ' : '') + 'Failed: ' + failed.join('; ');
      this.msg.textContent = text;
      this.msg.className = 'gp-msg' + (failed.length ? ' error' : '');
      this.startBtn.hidden = true;
      this.cancelBtn.textContent = 'Close';
      this.cancelBtn.focus();
    }
  }

  const api = {
    Player, ExportDialog, exportMp4, muxMp4, zipStore, crc32, readText, readInstructions,
    canExport, fmtTime, fmtBytes, saveBlob, mp4Name, baseName, displayFilter, fastRendering, tooltips,
  };
  root.guacwebPlayer = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
