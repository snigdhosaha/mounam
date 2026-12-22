'use strict';

/* ============================================================
   Mounam — corrected production build.
   Bugs from prior revision fixed:
     • handshake double-init guard (#rootDerived)
     • honest handshake: waits for both SDPs, canonicalizes them
     • replay detection uses per-frame seq from AAD, not chunkIndex
     • commit-reveal SAS actually verifies peer commit
     • compress/decompress tag byte disambiguates stored vs deflate
     • burn clears #incomingTransfers
     • object URLs revoked; bitmaps closed
     • WebRTCTransport.polite public getter
     • waitIceComplete uses addEventListener (no clobber)
     • input length cap before b64uDecode
   ============================================================ */

const PROTO_VERSION = 1;
const MAX_TOKEN_CHARS = 24000;
const MAX_DECOMPRESSED = 65536;
const ICE_GATHER_TIMEOUT = 4000;
const PAD_BUCKETS = [256, 1024, 4096, 16384];
const RATCHET_MAX_MSGS = 64;
const RATCHET_MAX_MS = 5 * 60 * 1000;
const SAS_COMMIT_DOMAIN = 'mounam-sas-v1';
const HKDF_INFO_ROOT = 'mounam-root-v1';
const HKDF_INFO_TX   = 'mounam-tx-chain-v1';
const HKDF_INFO_RX   = 'mounam-rx-chain-v1';
const HKDF_INFO_PQ   = 'mounam-pq-slot-v1';
const STORED_TAG = 0x00;
const DEFLATE_TAG = 0x01;

const MSG = Object.freeze({
  HANDSHAKE: 0x01, CHAT: 0x02, FILE_META: 0x03, FILE_CHUNK: 0x04,
  ACK: 0x05, CHAFF: 0x06, SAS_COMMIT: 0x07, SAS_REVEAL: 0x08,
  VIEW_ONCE: 0x09, REKEY: 0x0A
});

const td = new TextDecoder('utf-8', { fatal: false });
const te = new TextEncoder();

function b64uEncode(u8) {
  let s = '';
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk)
    s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function b64uDecode(str) {
  if (typeof str !== 'string' || str.length === 0 || str.length > MAX_TOKEN_CHARS)
    throw new Error('token invalid or too large');
  const clean = str.trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concatBytes(...arrs) {
  let len = 0; for (const a of arrs) len += a.length;
  const out = new Uint8Array(len); let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
function u32be(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; }
function u16be(n) { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n >>> 0, false); return b; }
function u64be(n) {
  const b = new Uint8Array(8); const dv = new DataView(b.buffer);
  dv.setUint32(0, Math.floor(n / 0x100000000), false); dv.setUint32(4, n >>> 0, false); return b;
}
function readU32be(u8, off) { return new DataView(u8.buffer, u8.byteOffset + off, 4).getUint32(0, false); }
function readU64be(u8, off) {
  const dv = new DataView(u8.buffer, u8.byteOffset + off, 8);
  return dv.getUint32(0, false) * 0x100000000 + dv.getUint32(4, false);
}

function toast(msg, kind = '') {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg; el.className = 'toast' + (kind ? ' ' + kind : '');
  el.hidden = false; clearTimeout(el._t);
  el._t = setTimeout(() => { el.hidden = true; }, 3200);
}

/* CRC-32C */
const CRC32C_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0x82F63B78 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();
function crc32c(u8) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < u8.length; i++) crc = CRC32C_TABLE[(crc ^ u8[i]) & 0xFF] ^ (crc >>> 8);
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

/* ============================================================
   TokenCodec — fixed tag-byte disambiguation.
   ============================================================ */
class TokenCodec {
  static MAGIC = new Uint8Array([0x4D, 0x55, 0x4E, 0x31]);

  static sanitizeSDP(sdp) {
    if (typeof sdp !== 'string') throw new Error('SDP not string');
    const lines = sdp.split(/\r?\n/);
    const keep = [];
    const allowed = [
      'v=', 'o=', 's=', 't=', 'a=group:', 'a=ice-ufrag:', 'a=ice-pwd:',
      'a=fingerprint:', 'a=setup:', 'a=mid:', 'a=sctp-port:', 'a=max-message-size:',
      'm=', 'c=', 'a=rtpmap:', 'a=fmtp:', 'a=rtcp-fb:', 'a=sendrecv', 'a=recvonly',
      'a=sendonly', 'a=inactive', 'a=candidate:', 'a=end-of-candidates', 'a=ice-options:'
    ];
    for (const ln of lines) {
      if (!ln) continue;
      if (allowed.some(p => ln.startsWith(p))) {
        if (ln.startsWith('a=candidate:')) {
          if (/ (host|srflx|relay) /.test(ln)) keep.push(ln);
        } else keep.push(ln);
      }
    }
    return keep.join('\r\n') + '\r\n';
  }

  static async compress(u8) {
    if (typeof CompressionStream === 'function') {
      try {
        const cs = new CompressionStream('deflate-raw');
        const writer = cs.writable.getWriter();
        writer.write(u8).catch(() => {});
        writer.close().catch(() => {});
        const reader = cs.readable.getReader();
        const chunks = []; let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.length;
          if (total > MAX_DECOMPRESSED) throw new Error('compressed output too large');
          chunks.push(value);
        }
        const out = concatBytes(new Uint8Array([DEFLATE_TAG]), concatBytes(...chunks));
        return out;
      } catch {
        /* fall through to stored */
      }
    }
    return concatBytes(new Uint8Array([STORED_TAG]), u8);
  }

  static async decompress(u8) {
    if (u8.length === 0) throw new Error('empty compressed payload');
    const tag = u8[0];
    const body = u8.slice(1);
    if (tag === STORED_TAG) {
      if (body.length > MAX_DECOMPRESSED) throw new Error('decompressed too large');
      return body;
    }
    if (tag !== DEFLATE_TAG) throw new Error('bad compression tag');
    if (typeof DecompressionStream !== 'function') throw new Error('DecompressionStream unavailable');
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    writer.write(body).catch(() => {});
    writer.close().catch(() => {});
    const reader = ds.readable.getReader();
    const chunks = []; let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_DECOMPRESSED) throw new Error('decompressed too large');
      chunks.push(value);
    }
    return concatBytes(...chunks);
  }

  static async encode(sdp) {
    const clean = TokenCodec.sanitizeSDP(sdp);
    const raw = te.encode(clean);
    const comp = await TokenCodec.compress(raw);
    const crc = u32be(crc32c(comp));
    const frame = concatBytes(TokenCodec.MAGIC, crc, comp);
    return b64uEncode(frame);
  }

  static async decode(token) {
    if (typeof token !== 'string' || token.length > MAX_TOKEN_CHARS)
      throw new Error('token too large');
    const frame = b64uDecode(token);
    if (frame.length < 9) throw new Error('token too short');
    for (let i = 0; i < 4; i++) if (frame[i] !== TokenCodec.MAGIC[i]) throw new Error('bad magic');
    const expected = readU32be(frame, 4);
    const body = frame.slice(8);
    const actual = crc32c(body);
    if (actual !== expected) throw new Error('CRC-32C mismatch');
    const raw = await TokenCodec.decompress(body);
    return td.decode(raw);
  }
}

/* ============================================================
   CryptoEngine — unchanged core, PQ slot honestly labelled.
   ============================================================ */
class CryptoEngine {
  static async init() {
    if (!globalThis.crypto || !crypto.subtle) throw new Error('WebCrypto unavailable');
    if (typeof crypto.getRandomValues !== 'function') throw new Error('CSPRNG unavailable');
    const test = new Uint8Array(32); crypto.getRandomValues(test);
    if (test.every(b => b === 0)) throw new Error('CSPRNG returned zeros');
    await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
    await crypto.subtle.importKey('raw', new Uint8Array(32), 'HKDF', false, ['deriveBits']);
    await crypto.subtle.importKey('raw', new Uint8Array(32), { name: 'AES-GCM' }, false, ['encrypt']);
    return true;
  }
  static randomBytes(n) { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; }
  static async generateECDH() {
    return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
  }
  static async exportPub(key) { return new Uint8Array(await crypto.subtle.exportKey('raw', key)); }
  static async importPub(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
  }
  static async deriveECDH(privateKey, peerPubRaw) {
    const pub = await CryptoEngine.importPub(peerPubRaw);
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, privateKey, 384);
    return new Uint8Array(bits);
  }
  static async derivePQSlot(peerPubRaw, localPubRaw, nonce) {
    const material = concatBytes(te.encode(HKDF_INFO_PQ), localPubRaw, peerPubRaw, nonce);
    return new Uint8Array(await crypto.subtle.digest('SHA-256', material));
  }
  static async hkdf(ikm, salt, info, length) {
    const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-384', salt, info }, key, length * 8);
    return new Uint8Array(bits);
  }
  static async sha384(u8) { return new Uint8Array(await crypto.subtle.digest('SHA-384', u8)); }
  static async sha256(u8) { return new Uint8Array(await crypto.subtle.digest('SHA-256', u8)); }

  static async deriveRootKey({ ecdhSecret, pqSecret, offerSDP, answerSDP, localPub, peerPub }) {
    const sdpHash = await CryptoEngine.sha384(te.encode(offerSDP + '\n' + answerSDP));
    const sortedPubs = [localPub, peerPub].map(p => b64uEncode(p)).sort().join('|');
    const transcript = await CryptoEngine.sha384(concatBytes(sdpHash, te.encode(sortedPubs)));
    const ikm = concatBytes(ecdhSecret, pqSecret || new Uint8Array(0), transcript);
    const salt = concatBytes(te.encode('mounam-salt-v1'), transcript.slice(0, 16));
    return CryptoEngine.hkdf(ikm, salt, te.encode(HKDF_INFO_ROOT), 32);
  }
  static async deriveChainKeys(rootKey) {
    const tx = await CryptoEngine.hkdf(rootKey, new Uint8Array(0), te.encode(HKDF_INFO_TX), 32);
    const rx = await CryptoEngine.hkdf(rootKey, new Uint8Array(0), te.encode(HKDF_INFO_RX), 32);
    return { tx, rx };
  }
  static async sasCommit(pubKey, nonce) {
    return CryptoEngine.sha256(concatBytes(te.encode(SAS_COMMIT_DOMAIN), pubKey, nonce));
  }
  static async sasDigest(peerPubA, peerPubB, nonceA, nonceB) {
    const sorted = [b64uEncode(peerPubA), b64uEncode(peerPubB)].sort().join('|');
    return CryptoEngine.sha256(concatBytes(te.encode(SAS_COMMIT_DOMAIN), te.encode(sorted), nonceA, nonceB));
  }
  static safetyNumber(digest) {
    let out = '';
    for (let i = 0; i < 20; i++) {
      const idx = (i * 5) % digest.length;
      const v = ((digest[idx] << 8) | digest[(idx + 1) % digest.length]) % 100000;
      out += String(v).padStart(5, '0');
    }
    return out;
  }
  static mantraFingerprint(digest) {
    const syl = ['Om','Bhu','Bhu','Svaha','Tat','Sav','Vi','Re','Nya','M',
                 'Sha','nti','Pra','Na','Va','Ha','ri','Om','A','U','M'];
    let out = '';
    for (let i = 0; i < 18; i++) {
      out += syl[digest[i] % syl.length] + (i % 3 === 2 ? ' · ' : ' ');
    }
    return out.trim().replace(/ ·$/, '');
  }
  static async importAES(rawKey) {
    return crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }
}

/* ============================================================
   RatchetSession — fixed: explicit per-frame seq, not chunkIndex.
   ============================================================ */
class RatchetSession {
  #txChain; #rxChain;
  #txEpoch = 0; #rxEpoch = 0;
  #txSeq = 0; #rxSeq = 0;
  #msgCount = 0; #lastRekey = 0;
  #txKey = null; #rxKey = null;
  #replaySet = new Set();
  #maxReplay = 4096;

  constructor(txChain, rxChain) {
    this.#txChain = txChain; this.#rxChain = rxChain;
    this.#lastRekey = Date.now();
  }
  get txEpoch() { return this.#txEpoch; }
  get rxEpoch() { return this.#rxEpoch; }
  get txSeq() { return this.#txSeq; }

  async #advance(chainKey) {
    const msgKeyRaw = await CryptoEngine.hkdf(chainKey, new Uint8Array(0), te.encode('mounam-msg-key'), 32);
    const nextChain = await CryptoEngine.hkdf(chainKey, new Uint8Array(0), te.encode('mounam-chain-next'), 32);
    return { key: await CryptoEngine.importAES(msgKeyRaw), nextChain };
  }
  async #getTxKey() {
    if (!this.#txKey) {
      const { key, nextChain } = await this.#advance(this.#txChain);
      this.#txKey = key; this.#txChain = nextChain;
    }
    return this.#txKey;
  }
  async #getRxKey() {
    if (!this.#rxKey) {
      const { key, nextChain } = await this.#advance(this.#rxChain);
      this.#rxKey = key; this.#rxChain = nextChain;
    }
    return this.#rxKey;
  }
  shouldRekey() {
    return this.#msgCount >= RATCHET_MAX_MSGS || (Date.now() - this.#lastRekey) > RATCHET_MAX_MS;
  }

  async encrypt(plaintext, msgType, transferId = 0, chunkIndex = 0, totalChunks = 0) {
    const key = await this.#getTxKey();
    const seq = this.#txSeq++;
    const iv = CryptoEngine.randomBytes(12);
    const aad = this.#buildAAD(msgType, this.#txEpoch, seq, transferId, chunkIndex, totalChunks);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext);
    this.#txKey = null; this.#msgCount++;
    return { iv, ciphertext: new Uint8Array(ct), epoch: this.#txEpoch, seq };
  }

  async decrypt(iv, ciphertext, msgType, epoch, seq, transferId = 0, chunkIndex = 0, totalChunks = 0) {
    const rkey = `${epoch}:${seq}`;
    if (this.#replaySet.has(rkey)) throw new Error('replay detected');
    this.#replaySet.add(rkey);
    if (this.#replaySet.size > this.#maxReplay)
      this.#replaySet.delete(this.#replaySet.values().next().value);
    if (Math.abs(epoch - this.#rxEpoch) > 1) throw new Error('epoch mismatch');
    const key = await this.#getRxKey();
    const aad = this.#buildAAD(msgType, epoch, seq, transferId, chunkIndex, totalChunks);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ciphertext);
    this.#rxKey = null;
    this.#rxSeq = Math.max(this.#rxSeq, seq + 1);
    return new Uint8Array(pt);
  }

  #buildAAD(msgType, epoch, seq, transferId, chunkIndex, totalChunks) {
    return concatBytes(
      new Uint8Array([PROTO_VERSION, msgType]),
      u32be(epoch), u64be(seq),
      u32be(transferId), u32be(chunkIndex), u32be(totalChunks)
    );
  }

  async rekey(newSecret) {
    const newRoot = await CryptoEngine.hkdf(newSecret, new Uint8Array(0), te.encode('mounam-rekey-v1'), 32);
    const { tx, rx } = await CryptoEngine.deriveChainKeys(newRoot);
    this.#txChain = tx; this.#rxChain = rx;
    this.#txKey = null; this.#rxKey = null;
    this.#txEpoch++; this.#rxEpoch++;
    this.#txSeq = 0; this.#rxSeq = 0;
    this.#msgCount = 0; this.#lastRekey = Date.now();
  }
}

/* ============================================================
   SynthAudio — fixed: resume() on first use.
   ============================================================ */
class SynthAudio {
  #ctx = null; #enabled = true;
  constructor() {
    this.#enabled = document.getElementById('chk-sensory')?.checked ?? true;
  }
  setEnabled(v) { this.#enabled = !!v; }
  #ensure() {
    if (!this.#ctx) {
      try { this.#ctx = new (window.AudioContext || window.webkitAudioContext)(); } catch { this.#ctx = null; }
    }
    if (this.#ctx && this.#ctx.state === 'suspended') this.#ctx.resume().catch(() => {});
    return this.#ctx;
  }
  tick() {
    if (!this.#enabled) return;
    const ctx = this.#ensure(); if (!ctx) return;
    const o = ctx.createOscillator(); const g = ctx.createGain();
    o.frequency.value = 880; o.type = 'sine';
    g.gain.setValueAtTime(0.03, ctx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.05);
    o.connect(g).connect(ctx.destination);
    o.start(); o.stop(ctx.currentTime + 0.06);
  }
  chime() {
    if (!this.#enabled) return;
    const ctx = this.#ensure(); if (!ctx) return;
    [528, 792, 1056].forEach((f, i) => {
      const o = ctx.createOscillator(); const g = ctx.createGain();
      o.frequency.value = f; o.type = 'sine';
      g.gain.setValueAtTime(0.04 / (i + 1), ctx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 1.2);
      o.connect(g).connect(ctx.destination);
      o.start(); o.stop(ctx.currentTime + 1.3);
    });
  }
  burnSweep() {
    if (!this.#enabled) return;
    const ctx = this.#ensure(); if (!ctx) return;
    const o = ctx.createOscillator(); const g = ctx.createGain(); const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass'; o.type = 'sawtooth';
    o.frequency.setValueAtTime(400, ctx.currentTime);
    o.frequency.exponentialRampToValueAtTime(40, ctx.currentTime + 1.0);
    filter.frequency.setValueAtTime(2000, ctx.currentTime);
    filter.frequency.exponentialRampToValueAtTime(100, ctx.currentTime + 1.0);
    g.gain.setValueAtTime(0.06, ctx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 1.1);
    o.connect(filter).connect(g).connect(ctx.destination);
    o.start(); o.stop(ctx.currentTime + 1.2);
  }
}

/* ============================================================
   WebRTCTransport — fixed: polite getter, ICE listener, stats.
   ============================================================ */
class WebRTCTransport {
  #pc = null; #dc = null; #polite = false;
  #abort = new AbortController();
  #onOpen = null; #onMessage = null; #onStateChange = null; #onStats = null;
  #statsTimer = null; #localECDH = null;

  constructor({ polite = false } = {}) { this.#polite = polite; }
  get pc() { return this.#pc; }
  get dc() { return this.#dc; }
  get polite() { return this.#polite; }
  get localECDH() { return this.#localECDH; }

  async init() {
    this.#pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun1.l.google.com:19302' }
      ],
      iceCandidatePoolSize: 2, bundlePolicy: 'max-bundle', rtcpMuxPolicy: 'require'
    });
    this.#pc.ondatachannel = (ev) => this.#attachDC(ev.channel);
    this.#pc.oniceconnectionstatechange = () => {
      if (this.#onStateChange) this.#onStateChange(this.#pc.iceConnectionState);
    };
    this.#localECDH = await CryptoEngine.generateECDH();
    return this;
  }

  createDataChannel() {
    const dc = this.#pc.createDataChannel('mounam', { ordered: true });
    dc.binaryType = 'arraybuffer';
    this.#attachDC(dc);
    return dc;
  }

  #attachDC(dc) {
    if (this.#dc === dc) return;
    this.#dc = dc; dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = 65536;
    dc.onopen = () => { if (this.#onOpen) this.#onOpen(); };
    dc.onmessage = (ev) => {
      if (this.#onMessage && ev.data instanceof ArrayBuffer)
        this.#onMessage(new Uint8Array(ev.data));
    };
    dc.onclose = () => { if (this.#onStateChange) this.#onStateChange('closed'); };
    dc.onerror = (e) => console.error('dc error', e);
  }

  onOpen(fn) { this.#onOpen = fn; }
  onMessage(fn) { this.#onMessage = fn; }
  onStateChange(fn) { this.#onStateChange = fn; }

  async waitIceComplete() {
    return new Promise((resolve) => {
      if (this.#pc.iceGatheringState === 'complete') return resolve();
      let done = false;
      const finish = () => { if (!done) { done = true; this.#pc.removeEventListener('icegatheringstatechange', onState); resolve(); } };
      const onState = () => { if (this.#pc.iceGatheringState === 'complete') { clearTimeout(timer); finish(); } };
      const timer = setTimeout(finish, ICE_GATHER_TIMEOUT);
      this.#pc.addEventListener('icegatheringstatechange', onState);
    });
  }

  async createOffer() {
    this.createDataChannel();
    const offer = await this.#pc.createOffer();
    await this.#pc.setLocalDescription(offer);
    await this.waitIceComplete();
    return this.#pc.localDescription.sdp;
  }
  async acceptOffer(offerSDP) {
    await this.#pc.setRemoteDescription({ type: 'offer', sdp: offerSDP });
    const answer = await this.#pc.createAnswer();
    await this.#pc.setLocalDescription(answer);
    await this.waitIceComplete();
    return this.#pc.localDescription.sdp;
  }
  async acceptAnswer(answerSDP) {
    await this.#pc.setRemoteDescription({ type: 'answer', sdp: answerSDP });
  }
  send(u8) {
    if (!this.#dc || this.#dc.readyState !== 'open') throw new Error('dc not open');
    this.#dc.send(u8);
  }
  async waitBufferDrain(threshold = 65536, signal) {
    if (!this.#dc || this.#dc.bufferedAmount <= threshold) return;
    await new Promise((resolve, reject) => {
      const onLow = () => { cleanup(); resolve(); };
      const onAbort = () => { cleanup(); reject(new Error('aborted')); };
      const cleanup = () => {
        this.#dc.removeEventListener('bufferedamountlow', onLow);
        signal?.removeEventListener('abort', onAbort);
      };
      this.#dc.addEventListener('bufferedamountlow', onLow);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }
  startStats(onStats) {
    this.#onStats = onStats;
    this.#statsTimer = setInterval(async () => {
      if (!this.#pc) return;
      try {
        const stats = await this.#pc.getStats();
        let rtt = null, pairType = null, bytesSent = 0, bytesRecv = 0;
        stats.forEach((r) => {
          if (r.type === 'candidate-pair' && r.state === 'succeeded') {
            rtt = r.currentRoundTripTime ? Math.round(r.currentRoundTripTime * 1000) : null;
            if (r.remoteCandidateId) {
              const rc = stats.get(r.remoteCandidateId);
              if (rc) pairType = rc.candidateType || null;
            }
          }
          if (r.type === 'transport') {
            bytesSent = r.bytesSent || bytesSent;
            bytesRecv = r.bytesReceived || bytesRecv;
          }
        });
        if (this.#onStats) this.#onStats({ rtt, pairType, bytesSent, bytesRecv });
      } catch { /* transient */ }
    }, 2000);
  }
  stopStats() { if (this.#statsTimer) { clearInterval(this.#statsTimer); this.#statsTimer = null; } }
  close() {
    this.#abort.abort(); this.stopStats();
    try { this.#dc?.close(); } catch {}
    try { this.#pc?.close(); } catch {}
    this.#dc = null; this.#pc = null;
  }
}

/* ============================================================
   ChunkTransferManager — fixed: frame packs seq explicitly.
   ============================================================ */
class ChunkTransferManager {
  #transport; #ratchet; #chunkSize = 16384;
  #nextId = 1; #abort = new AbortController();

  constructor(transport, ratchet) {
    this.#transport = transport; this.#ratchet = ratchet;
  }

  #packFrame(msgType, enc, transferId, chunkIndex, totalChunks) {
    return concatBytes(
      new Uint8Array([PROTO_VERSION, msgType]),
      u32be(enc.epoch),
      u32be(transferId), u32be(chunkIndex), u32be(totalChunks),
      u64be(enc.seq),
      enc.iv, enc.ciphertext
    );
  }

  async sendFile(file, onProgress) {
    const buf = new Uint8Array(await file.arrayBuffer());
    const transferId = this.#nextId++;
    const totalChunks = Math.ceil(buf.length / this.#chunkSize) || 1;
    const metaObj = {
      id: transferId, name: file.name.slice(0, 200), size: buf.length,
      type: (file.type || 'application/octet-stream').slice(0, 100),
      totalChunks
    };
    const metaEnc = await this.#ratchet.encrypt(te.encode(JSON.stringify(metaObj)), MSG.FILE_META, transferId, 0, 1);
    this.#transport.send(this.#packFrame(MSG.FILE_META, metaEnc, transferId, 0, 1));
    if (onProgress) onProgress(0, totalChunks);
    for (let i = 0; i < totalChunks; i++) {
      if (this.#abort.signal.aborted) throw new Error('aborted');
      const chunk = buf.slice(i * this.#chunkSize, (i + 1) * this.#chunkSize);
      const enc = await this.#ratchet.encrypt(chunk, MSG.FILE_CHUNK, transferId, i, totalChunks);
      await this.#transport.waitBufferDrain(262144, this.#abort.signal);
      this.#transport.send(this.#packFrame(MSG.FILE_CHUNK, enc, transferId, i, totalChunks));
      if (onProgress) onProgress(i + 1, totalChunks);
    }
    return transferId;
  }

  async sendViewOnce(blob, onProgress) {
    const buf = new Uint8Array(await blob.arrayBuffer());
    const transferId = this.#nextId++;
    const totalChunks = Math.ceil(buf.length / this.#chunkSize) || 1;
    const metaObj = {
      id: transferId, name: 'view-once', size: buf.length,
      type: (blob.type || 'image/jpeg').slice(0, 100),
      totalChunks, viewOnce: true
    };
    const metaEnc = await this.#ratchet.encrypt(te.encode(JSON.stringify(metaObj)), MSG.FILE_META, transferId, 0, 1);
    this.#transport.send(this.#packFrame(MSG.FILE_META, metaEnc, transferId, 0, 1));
    for (let i = 0; i < totalChunks; i++) {
      if (this.#abort.signal.aborted) throw new Error('aborted');
      const chunk = buf.slice(i * this.#chunkSize, (i + 1) * this.#chunkSize);
      const enc = await this.#ratchet.encrypt(chunk, MSG.VIEW_ONCE, transferId, i, totalChunks);
      await this.#transport.waitBufferDrain(262144, this.#abort.signal);
      this.#transport.send(this.#packFrame(MSG.VIEW_ONCE, enc, transferId, i, totalChunks));
      if (onProgress) onProgress(i + 1, totalChunks);
    }
    return transferId;
  }
  abort() { this.#abort.abort(); }
}

/* ============================================================
   TerminalUI — fixed handshake, SAS verification, burn.
   ============================================================ */
class TerminalUI {
  #state = 'BOOT';
  #elements = {};
  #trackedBuffers = [];
  #bitmaps = [];
  #objectURLs = [];
  #mediaTracks = [];
  #ratchet = null;
  #transport = null;
  #transfer = null;
  #audio = null;
  #burnArmed = false;
  #viewOnceTimer = null;
  #viewOnceBitmap = null;
  #viewOnceSource = null;
  #statsLast = { bytesSent: 0, bytesRecv: 0, ts: Date.now() };
  #localPubRaw = null;
  #peerPubRaw = null;
  #pqNonce = null;
  #pqPeerNonce = null;
  #rootDerived = false;
  #sasLocalNonce = null;
  #sasLocalCommit = null;
  #sasPeerCommit = null;
  #sasPeerNonce = null;
  #incomingTransfers = new Map();
  #chaffTimer = null;
  #rekeyTimer = null;

  constructor() {
    this.#audio = new SynthAudio();
    this.#cacheElements();
    this.#bindEvents();
  }

  #cacheElements() {
    const ids = [
      'app','pill-state','pill-suite','pill-trace',
      'panel-boot','panel-handshake','panel-console',
      'boot-checks','boot-bar-fill',
      'btn-initiate','offer-wrap','offer-token','btn-copy-offer','offer-meta',
      'answer-input','btn-apply-answer',
      'offer-input','btn-join','answer-wrap','answer-token','btn-copy-answer','answer-meta',
      'chat-log','composer-input','btn-send','file-input','btn-viewonce',
      'tele-rtt','tele-pair','tele-epoch','tele-bucket','tele-throughput',
      'chk-chaff','chk-pad','chk-sensory',
      'pip','pip-video','btn-cam','btn-screen','btn-media-stop',
      'btn-sas','modal-sas','sas-num','sas-mantra','sas-hint','btn-sas-close',
      'modal-viewonce','
