const enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: true });
const $ = (id) => document.getElementById(id);
const must = (ok, why) => { if (!ok) throw new Error(why); };
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (out.set(p, at), at + p.length), 0);
  return out;
};
/** Length prefixes keep transcript field boundaries unambiguous. */
const framed = (...parts) => cat(...parts.flatMap((p) => {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, p.length);
  return [len, p];
}));
/**
 * Best-effort zeroization. JS strings (chat text, SDP, DOM text) are immutable and the
 * engine or OS may keep copies of any buffer. CryptoKeys can only be dereferenced.
 */
const tracked = new Set();
const track = (b) => (tracked.add(b), b);
const wipe = (b) => { if (b.length <= 65536) crypto.getRandomValues(b); b.fill(0); tracked.delete(b); };

class TokenCodec {
  static #crc32c(bytes) {
    let c = ~0;
    for (const b of bytes) {
      c ^= b;
      for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (0x82f63b78 & -(c & 1));
    }
    return ~c >>> 0;
  }
  static async #pipe(bytes, stream, cap) {
    const reader = new Blob([bytes]).stream().pipeThrough(stream).getReader();
    const chunks = [];
    for (let total = 0; ;) {
      const { done, value } = await reader.read();
      if (done) return cat(...chunks);
      total += value.length;
      if (total > cap) { await reader.cancel(); throw new Error('Token expands past the size limit'); }
      chunks.push(value);
    }
  }
  static async encode(obj) {
    const body = await this.#pipe(enc.encode(JSON.stringify(obj)), new CompressionStream('deflate-raw'), 8192);
    const out = cat(new Uint8Array(4), body);
    new DataView(out.buffer).setUint32(0, this.#crc32c(body));
    return btoa(String.fromCharCode(...out)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  static async decode(token, type) {
    must(token.length > 8 && token.length <= 8192 && /^[\w-]+$/.test(token), 'Token is malformed or too large');
    const raw = Uint8Array.from(atob(token.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const body = raw.subarray(4);
    must(new DataView(raw.buffer).getUint32(0) === this.#crc32c(body), 'Checksum failed: copy the whole token again');
    const obj = JSON.parse(dec.decode(await this.#pipe(body, new DecompressionStream('deflate-raw'), 16384)));
    this.validate(obj, type);
    return obj;
  }
  static validate(o, type) {
    must(o && o.t === type, type === 'o' ? 'Expected an offer token' : 'Expected an answer token');
    must(/^[\w+/]{4,256}$/.test(o.u) && /^[\w+/]{22,256}$/.test(o.p), 'Bad ICE credentials');
    must(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/i.test(o.f), 'Bad DTLS fingerprint');
    must(type === 'o' ? o.s === 'actpass' : ['active', 'passive'].includes(o.s), 'Bad DTLS role');
    must(Array.isArray(o.c) && o.c.length <= 24 && o.c.every((c) => this.candidate(c) === c), 'Bad ICE candidate');
  }
  static candidate(line) {
    return /^candidate:[\w+/]{1,32} 1 udp \d{1,10} (?:[\da-f.:]{2,45}|[\w-]{1,64}\.local) \d{1,5} typ (?:host|srflx|relay)(?: raddr [\da-f.:]{2,45} rport \d{1,5})?/i.exec(line)?.[0];
  }
  /** Only validated fields survive; the peer never supplies raw SDP. */
  static fields(sdp, t) {
    const get = (name) => sdp.match(new RegExp(`^a=${name}:(?:sha-256 )?([^\\r\\n]+)`, 'm'))?.[1];
    const c = sdp.split(/\r?\n/).map((l) => this.candidate(l.slice(2))).filter(Boolean).slice(0, 24);
    const o = { t, u: get('ice-ufrag'), p: get('ice-pwd'), f: get('fingerprint'), s: get('setup'), c };
    this.validate(o, t);
    return o;
  }
  static sdp(o) {
    return ['v=0', 'o=- 1 1 IN IP4 127.0.0.1', 's=-', 't=0 0', 'a=group:BUNDLE 0',
      'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0', 'a=mid:0',
      `a=ice-ufrag:${o.u}`, `a=ice-pwd:${o.p}`, `a=fingerprint:sha-256 ${o.f}`, `a=setup:${o.s}`,
      'a=sctp-port:5000', 'a=max-message-size:65536', ...o.c.map((c) => `a=${c}`), ''].join('\r\n');
  }
}

class CryptoEngine {
  static async identity() {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const reveal = cat(pub, crypto.getRandomValues(new Uint8Array(32)));
    return { key: pair.privateKey, reveal, commit: await this.hash('SHA-256', reveal) };
  }
  static async hash(alg, data) { return new Uint8Array(await crypto.subtle.digest(alg, data)); }
  static async hkdf(ikm, salt, label, bytes) {
    const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const params = { name: 'HKDF', hash: 'SHA-384', salt, info: enc.encode(label) };
    return track(new Uint8Array(await crypto.subtle.deriveBits(params, key, bytes * 8)));
  }
  /** a is always the initiator's reveal, b the joiner's, so both sides hash identically. */
  static async agree(me, peerReveal, offer, answer, a, b) {
    const peer = await crypto.subtle.importKey('raw', peerReveal.slice(0, 97), { name: 'ECDH', namedCurve: 'P-384' }, false, []);
    const secret = track(new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, me.key, 384)));
    const sorted = [a.slice(0, 97), b.slice(0, 97)].sort((x, y) => { const i = x.findIndex((v, n) => v !== y[n]); return i < 0 ? 0 : x[i] - y[i]; });
    const transcript = await this.hash('SHA-384', framed(enc.encode('mounam-v1'), enc.encode(offer), enc.encode(answer), a, b, ...sorted));
    const out = await this.hkdf(secret, transcript, 'mounam root', 156);
    const result = { i2r: track(out.slice(0, 48)), r2i: track(out.slice(48, 96)), sas: out.slice(96) };
    wipe(secret); wipe(out);
    return result;
  }
  static safetyNumber(s) {
    return Array.from({ length: 12 }, (_, g) =>
      String(s.subarray(g * 5, g * 5 + 5).reduce((n, v) => (n * 256 + v) % 100000, 0)).padStart(5, '0')).join(' ');
  }
  /** 16 syllables, 6 unbiased bits each (96 bits). */
  static mantra(s) {
    const c = 'कगचजतदनपबमयरलवसह', v = ['', 'ि', 'ु', 'ो'];
    const r = ['k', 'g', 'c', 'j', 't', 'd', 'n', 'p', 'b', 'm', 'y', 'r', 'l', 'v', 's', 'h'];
    const idx = Array.from(s.subarray(0, 16), (x) => x & 63);
    const join = (f) => [0, 4, 8, 12].map((i) => idx.slice(i, i + 4).map(f).join('')).join(' ');
    return `${join((n) => c[n >> 2] + v[n & 3])}\n${join((n) => r[n >> 2] + 'aiuo'[n & 3])}`;
  }
}

/**
 * Directional hash ratchet. Frame: ver(1) type(1) epoch(4) transfer(4) chunk(4) total(4) IV(12) ciphertext.
 * AAD is the 18-byte header plus a 64-bit sequence that both ends count implicitly
 * (the channel is ordered), so any replay, drop or reorder fails authentication.
 * Callers serialize seal() and open().
 */
class RatchetSession {
  static BUCKETS = [256, 1024, 4096, 16384];
  #tx; #rx; #txSeq = 0n; #rxSeq = 0n;
  bucket = 0;
  constructor(tx, rx) { this.#tx = tx; this.#rx = rx; }
  async #step(chain, usage) {
    const out = await CryptoEngine.hkdf(chain, new Uint8Array(48), 'mounam step', 80);
    const key = await crypto.subtle.importKey('raw', out.subarray(48), 'AES-GCM', false, [usage]);
    const next = track(out.slice(0, 48));
    wipe(out);
    return { key, next };
  }
  #params(header, seq) {
    const n = new Uint8Array(8);
    new DataView(n.buffer).setBigUint64(0, seq);
    return { name: 'AES-GCM', iv: header.slice(18, 30), additionalData: cat(header.subarray(0, 18), n) };
  }
  async seal(type, id, data) {
    const size = RatchetSession.BUCKETS.find((b) => b >= data.length + 2);
    must(size, 'Message is too long');
    const plain = track(new Uint8Array(size));
    new DataView(plain.buffer).setUint16(0, data.length);
    plain.set(data, 2);
    const header = new Uint8Array(30), view = new DataView(header.buffer);
    header.set([1, type]);
    view.setUint32(6, id);
    view.setUint32(14, 1);
    crypto.getRandomValues(header.subarray(18));
    const { key, next } = await this.#step(this.#tx, 'encrypt');
    const sealed = await crypto.subtle.encrypt(this.#params(header, this.#txSeq++), key, plain);
    wipe(plain); wipe(this.#tx);
    this.#tx = next;
    this.bucket = size;
    return cat(header, new Uint8Array(sealed));
  }
  async open(frame) {
    must(frame.length >= 302 && frame.length <= 16430 && frame[0] === 1, 'Bad frame');
    const view = new DataView(frame.buffer);
    must(view.getUint32(2) === 0 && view.getUint32(10) === 0 && view.getUint32(14) === 1, 'Unsupported frame header');
    const { key, next } = await this.#step(this.#rx, 'decrypt');
    const plain = track(new Uint8Array(await crypto.subtle.decrypt(this.#params(frame, this.#rxSeq), key, frame.subarray(30))));
    const length = new DataView(plain.buffer).getUint16(0);
    must(length <= plain.length - 2, 'Bad padding length');
    const data = track(plain.slice(2, 2 + length));
    wipe(plain); wipe(this.#rx);
    this.#rx = next; this.#rxSeq++;
    return { type: frame[1], id: view.getUint32(6), data };
  }
}

class WebRTCTransport {
  #pc = new RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }] });
  #dc = this.#pc.createDataChannel('mounam', { negotiated: true, id: 0, ordered: true });
  bytes = 0;
  constructor({ open, data, down }, signal) {
    this.#dc.binaryType = 'arraybuffer';
    this.#dc.addEventListener('open', open, { signal });
    this.#dc.addEventListener('close', down, { signal });
    this.#dc.addEventListener('message', (e) => {
      if (!(e.data instanceof ArrayBuffer) || e.data.byteLength > 16430) return down();
      this.bytes += e.data.byteLength;
      data(new Uint8Array(e.data));
    }, { signal });
    this.#pc.addEventListener('connectionstatechange', () => this.#pc.connectionState === 'failed' && down(), { signal });
  }
  async #gathered() {
    const ctl = new AbortController();
    await new Promise((done) => {
      const timer = setTimeout(done, 5000);
      const check = () => { if (this.#pc.iceGatheringState === 'complete') { clearTimeout(timer); done(); } };
      this.#pc.addEventListener('icegatheringstatechange', check, { signal: ctl.signal });
      check();
    });
    ctl.abort();
  }
  async describe(type) {
    await this.#pc.setLocalDescription();
    await this.#gathered();
    return TokenCodec.fields(this.#pc.localDescription.sdp, type);
  }
  accept(o) { return this.#pc.setRemoteDescription({ type: o.t === 'o' ? 'offer' : 'answer', sdp: TokenCodec.sdp(o) }); }
  send(frame) {
    must(this.#dc.readyState === 'open' && this.#dc.bufferedAmount < 1 << 20, 'Channel is closed or congested');
    this.#dc.send(frame);
    this.bytes += frame.length;
  }
  async stats() {
    const report = await this.#pc.getStats();
    const all = [...report.values()];
    const transport = all.find((s) => s.type === 'transport');
    const pair = report.get(transport?.selectedCandidatePairId) ?? all.find((s) => s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded');
    return { rtt: Math.round((pair?.currentRoundTripTime ?? 0) * 1000), path: report.get(pair?.localCandidateId)?.candidateType ?? 'unknown' };
  }
  close() { this.#dc.close(); this.#pc.close(); }
}

class TerminalUI {
  static NEXT = { BOOT: ['IDLE'], IDLE: ['GATHERING'], GATHERING: ['HANDSHAKE'], HANDSHAKE: ['VERIFIED'], VERIFIED: [], BURNED: [] };
  #state = 'BOOT'; #abort = new AbortController(); #link; #session; #me; #role; #offer; #answer;
  #peerCommit; #rx = Promise.resolve(); #tx = Promise.resolve();
  #nextId = 1; #pending = new Map(); #held = []; #lastEsc = 0; #timers = []; #last = 0;
  #to(state) {
    must(state === 'BURNED' || TerminalUI.NEXT[this.#state].includes(state), `Invalid step ${this.#state} → ${state}`);
    this.#state = document.body.dataset.state = state;
    $('state').textContent = state;
  }
  async boot() {
    const signal = this.#abort.signal;
    const on = (el, ev, fn) => el.addEventListener(ev, (e) => Promise.resolve(fn(e)).catch((err) => this.#fail(err)), { signal });
    on($('burn'), 'click', () => this.burn('Burned. Reload to start again.'));
    on(document, 'keydown', (e) => {
      if (e.key !== 'Escape' || e.repeat) return;
      if (e.timeStamp - this.#lastEsc < 600) this.burn('Burned. Reload to start again.');
      this.#lastEsc = e.timeStamp;
    });
    on(window, 'pagehide', () => this.burn('Burned. Reload to start again.'));
    must(window.isSecureContext && crypto.subtle && window.CompressionStream && window.RTCPeerConnection, 'This browser or origin lacks required APIs (HTTPS is needed)');
    this.#me = await CryptoEngine.identity();
    await CryptoEngine.hkdf(new Uint8Array(32), new Uint8Array(0), 'boot', 32).then(wipe);
    await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    this.#to('IDLE');
    on($('init'), 'click', () => this.#start('i'));
    on($('join'), 'click', () => this.#start('r'));
    on($('connect'), 'click', async () => {
      must(this.#role === 'i' && this.#state === 'HANDSHAKE' && !this.#answer, 'Create an offer first');
      const answer = await TokenCodec.decode($('in').value.trim(), 'a');
      this.#answer = JSON.stringify(answer);
      await this.#link.accept(answer);
    });
    on($('copy'), 'click', () => navigator.clipboard.writeText($('out').value));
    on($('match'), 'click', () => {
      this.#to('VERIFIED');
      $('sas').close();
      $('text').disabled = $('send').disabled = false;
      this.#held.splice(0).forEach((m) => this.#show(m));
    });
    on($('mismatch'), 'click', () => this.burn('Codes differed, so the session was burned.'));
    on($('sas'), 'cancel', (e) => e.preventDefault());
    on($('send'), 'click', () => this.#say());
    on($('text'), 'keydown', (e) => e.key === 'Enter' && !e.isComposing && this.#say());
    this.#status('Start an offer, or paste a peer’s offer and join.');
  }
  async #start(role) {
    this.#to('GATHERING');
    $('init').disabled = $('join').disabled = true;
    this.#role = role;
    this.#link = new WebRTCTransport({
      open: () => role === 'i' && this.#link.send(this.#me.commit),
      data: (f) => { this.#rx = this.#rx.then(() => this.#state !== 'BURNED' && this.#receive(f)).catch((e) => this.#fail(e)); },
      down: () => this.burn('Connection lost. Session burned.'),
    }, this.#abort.signal);
    this.#status('Gathering network routes…');
    if (role === 'r') {
      const offer = await TokenCodec.decode($('in').value.trim(), 'o');
      this.#offer = JSON.stringify(offer);
      await this.#link.accept(offer);
    }
    const mine = await this.#link.describe(role === 'i' ? 'o' : 'a');
    if (role === 'i') this.#offer = JSON.stringify(mine); else this.#answer = JSON.stringify(mine);
    $('out').value = await TokenCodec.encode(mine);
    this.#to('HANDSHAKE');
    this.#status(role === 'i' ? 'Send your offer, paste the answer above, then connect.' : 'Send this answer back to the initiator.');
  }
  async #receive(frame) {
    if (this.#session) return this.#message(await this.#session.open(frame));
    if (this.#role === 'r' && !this.#peerCommit) {
      must(frame.length === 32, 'Bad commitment');
      this.#peerCommit = frame;
      return this.#link.send(this.#me.reveal);
    }
    must(frame.length === 129, 'Bad key reveal');
    const initiator = this.#role === 'i';
    if (!initiator) {
      const check = await CryptoEngine.hash('SHA-256', frame);
      must(check.every((v, i) => v === this.#peerCommit[i]), 'Commitment mismatch');
    }
    const [a, b] = initiator ? [this.#me.reveal, frame] : [frame, this.#me.reveal];
    const k = await CryptoEngine.agree(this.#me, frame, this.#offer, this.#answer, a, b);
    this.#session = initiator ? new RatchetSession(k.i2r, k.r2i) : new RatchetSession(k.r2i, k.i2r);
    if (initiator) this.#link.send(this.#me.reveal);
    this.#me = null;
    $('number').textContent = CryptoEngine.safetyNumber(k.sas);
    $('mantra').textContent = CryptoEngine.mantra(k.sas);
    wipe(k.sas);
    $('sas').showModal();
    this.#timers.push(setInterval(() => this.#telemetry().catch(() => {}), 2000));
    this.#chaff();
  }
  /** Types: 1 chat, 2 ack, 3 chaff. */
  #post(type, id, data) {
    this.#tx = this.#tx.then(async () => {
      if (this.#state === 'BURNED') return;
      this.#link.send(await this.#session.seal(type, id, data));
      wipe(data);
    }).catch((e) => this.#fail(e));
  }
  #chaff() {
    this.#timers.push(setTimeout(() => {
      if ($('chaff').checked) this.#post(3, 0, new Uint8Array(0));
      this.#chaff();
    }, 1500 + (crypto.getRandomValues(new Uint16Array(1))[0] % 2000)));
  }
  #message({ type, id, data }) {
    if (type === 1) {
      const message = { id, text: dec.decode(data) };
      if (this.#state === 'VERIFIED') this.#show(message);
      else { must(this.#held.length < 50, 'Too many unverified messages'); this.#held.push(message); }
    } else if (type === 2) {
      const line = this.#pending.get(id);
      if (line) line.dataset.ack = 'delivered';
      this.#pending.delete(id);
    } else must(type === 3, 'Unknown message type');
    wipe(data);
  }
  #line(who, text) {
    const li = document.createElement('li');
    li.className = who;
    li.textContent = text;
    $('log').append(li);
    li.scrollIntoView({ block: 'end' });
    return li;
  }
  #show({ id, text }) { this.#line('peer', text); this.#post(2, id, new Uint8Array(0)); }
  #say() {
    const text = $('text').value;
    if (this.#state !== 'VERIFIED' || !text.trim()) return;
    const data = track(enc.encode(text));
    if (data.length > 16382) { wipe(data); return this.#status('Message is too long (16 KB limit).'); }
    $('text').value = '';
    const id = this.#nextId++;
    const line = this.#line('me', text);
    line.dataset.ack = 'sending';
    this.#pending.set(id, line);
    this.#post(1, id, data);
  }
  async #telemetry() {
    const { rtt, path } = await this.#link.stats();
    const rate = ((this.#link.bytes - this.#last) / 2048).toFixed(1);
    this.#last = this.#link.bytes;
    $('hud').textContent = `RTT ${rtt} ms | path ${path} | epoch 0 | bucket ${this.#session.bucket} B | ${rate} KiB/s`;
  }
  #status(text) { $('status').textContent = text; }
  #fail(error) { this.burn(`${error.message || 'Operation failed'}. Session burned; reload to retry.`); }
  burn(reason) {
    if (this.#state === 'BURNED') return;
    this.#to('BURNED');
    this.#abort.abort();
    this.#timers.forEach(clearTimeout);
    this.#link?.close();
    [...tracked].forEach(wipe);
    if (this.#me) wipe(this.#me.reveal);
    this.#me = this.#session = this.#link = this.#offer = this.#answer = null;
    this.#held.length = 0;
    this.#pending.clear();
    for (const id of ['in', 'out', 'text']) $(id).value = '';
    for (const id of ['log', 'number', 'mantra', 'hud']) $(id).replaceChildren();
    $('sas').close();
    document.querySelectorAll('button, textarea, input').forEach((el) => { el.disabled = true; });
    this.#status(reason);
  }
}

const ui = new TerminalUI();
ui.boot().catch((e) => ui.burn(e.message));
