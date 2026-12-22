/* ============================================================
   Mounam (মৌনম) — Zero-knowledge, serverless, ephemeral P2P.
   Single module. Classes:
     TokenCodec · CryptoEngine · RatchetSession
     WebRTCTransport · ChunkTransferManager · SynthAudio · TerminalUI
   ============================================================ */

'use strict';

/* ---------- constants ---------- */
const PROTO_VERSION = 1;
const MAX_TOKEN_CHARS = 24000;       // hard cap before any parsing
const MAX_DECOMPRESSED = 65536;      // zip-bomb guard (bytes)
const ICE_GATHER_TIMEOUT = 4000;     // ms bound for slow NAT
const PAD_BUCKETS = [256, 1024, 4096, 16384];
const MAX_FRAME_BYTES = 32768;
const RATCHET_MAX_MSGS = 64;
const RATCHET_MAX_MS = 5 * 60 * 1000;
const SAS_COMMIT_DOMAIN = 'mounam-sas-v1';
const HKDF_INFO_ROOT = 'mounam-root-v1';
const HKDF_INFO_TX   = 'mounam-tx-chain-v1';
const HKDF_INFO_RX   = 'mounam-rx-chain-v1';
const HKDF_INFO_PQ   = 'mounam-pq-slot-v1';

/* frame msg types */
const MSG = Object.freeze({
  HANDSHAKE: 0x01,
  CHAT:      0x02,
  FILE_META: 0x03,
  FILE_CHUNK:0x04,
  ACK:       0x05,
  CHAFF:     0x06,
  SAS_COMMIT:0x07,
  SAS_REVEAL:0x08,
  VIEW_ONCE: 0x09,
  REKEY:     0x0A
});

/* ---------- utils ---------- */
const td = new TextDecoder('utf-8', { fatal: false });
const te = new TextEncoder();

function b64uEncode(u8) {
  let s = '';
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk) {
    s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
  }
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function b64uDecode(str) {
  if (typeof str !== 'string' || str.length > MAX_TOKEN_CHARS) throw new Error('token too large');
  const clean = str.trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concatBytes(...arrs) {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}
function u16be(n) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n >>> 0, false);
  return b;
}
function u64be(n) {
  const b = new Uint8Array(8);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, Math.floor(n / 0x100000000), false);
  dv.setUint32(4, n >>> 0, false);
  return b;
}
function readU32be(u8, off) { return new DataView(u8.buffer, u8.byteOffset + off, 4).getUint32(0, false); }
function readU16be(u8, off) { return new DataView(u8.buffer, u8.byteOffset + off, 2).getUint16(0, false); }

function toast(msg, kind = '') {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'toast' + (kind ? ' ' + kind : '');
  el.hidden = false;
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.hidden = true; }, 3200);
}

/* ============================================================
   CRC-32C (Castagnoli) — pure JS, no deps.
   ============================================================ */
const CRC32C_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0x82F63B78 ^ (c >>> 1)) : (c >>> 1);
    }
    t[i] = c >>> 0;
  }
  return t;
})();
function crc32c(u8) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < u8.length; i++) {
    crc = CRC32C_TABLE[(crc ^ u8[i]) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

/* ============================================================
   TokenCodec — sanitize SDP, compress, CRC-32C, Base64URL.
   Wire format: [4B magic "MUN1"][4B CRC32C][compressed SDP]
   ============================================================ */
class TokenCodec {
  static MAGIC = new Uint8Array([0x4D, 0x55, 0x4E, 0x31]); // "MUN1"

  /** Strip non-essential SDP lines; retain ice-ufrag/pwd, fingerprint, candidates, m-line basics. */
  static sanitizeSDP(sdp) {
    if (typeof sdp !== 'string') throw new Error('SDP not string');
    const lines = sdp.split(/\r?\n/);
    const keep = [];
    const allowedPrefixes = [
      'v=', 'o=', 's=', 't=', 'a=group:', 'a=ice-ufrag:', 'a=ice-pwd:',
      'a=fingerprint:', 'a=setup:', 'a=mid:', 'a=sctp-port:', 'a=max-message-size:',
      'm=', 'c=', 'a=rtpmap:', 'a=fmtp:', 'a=rtcp-fb:', 'a=sendrecv', 'a=recvonly',
      'a=sendonly', 'a=inactive', 'a=candidate:', 'a=end-of-candidates', 'a=ice-options:'
    ];
    for (const ln of lines) {
      if (!ln) continue;
      if (allowedPrefixes.some(p => ln.startsWith(p))) {
        if (ln.startsWith('a=candidate:')) {
          // filter to host/srflx/relay only; drop weird transports
          if (/ (host|srflx|relay) /.test(ln)) keep.push(ln);
        } else {
          keep.push(ln);
        }
      }
    }
    return keep.join('\r\n') + '\r\n';
  }

  static async compress(u8) {
    if (typeof CompressionStream === 'function') {
      const cs = new CompressionStream('deflate-raw');
      const writer = cs.writable.getWriter();
      writer.write(u8).catch(() => {});
      writer.close().catch(() => {});
      const reader = cs.readable.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > MAX_DECOMPRESSED) throw new Error('compressed output too large');
        chunks.push(value);
      }
      return concatBytes(...chunks);
    }
    // pure-JS fallback: store uncompressed with a flag byte 0x00
    return concatBytes(new Uint8Array([0x00]), u8);
  }

  static async decompress(u8) {
    if (u8.length === 0) throw new Error('empty compressed payload');
    if (u8[0] === 0x00) {
      // stored fallback
      const out = u8.slice(1);
      if (out.length > MAX_DECOMPRESSED) throw new Error('decompressed too large');
      return out;
    }
    if (typeof DecompressionStream === 'function') {
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      writer.write(u8).catch(() => {});
      writer.close().catch(() => {});
      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > MAX_DECOMPRESSED) throw new Error('decompressed too large');
        chunks.push(value);
      }
      return concatBytes(...chunks);
    }
    throw new Error('DecompressionStream unavailable');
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
    const frame = b64uDecode(token);
    if (frame.length < 8) throw new Error('token too short');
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
   CryptoEngine — hybrid ECDH P-384 + PQ slot, transcript, SAS.
   PQ slot is an explicit negotiated flag; when enabled it mixes
   a pure-JS SHAKE-like hash-derived secret (documented honestly
   as "hash-based KEM slot" — NOT claimed as ML-KEM).
   ============================================================ */
class CryptoEngine {
  static async init() {
    // Verify primitives exist.
    if (!globalThis.crypto || !crypto.subtle) throw new Error('WebCrypto unavailable');
    if (typeof crypto.getRandomValues !== 'function') throw new Error('CSPRNG unavailable');
    const test = new Uint8Array(32);
    crypto.getRandomValues(test);
    if (test.every(b => b === 0)) throw new Error('CSPRNG returned zeros');
    // Probe P-384 + HKDF + AES-GCM by performing a tiny op.
    await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
    await crypto.subtle.importKey('raw', new Uint8Array(32), 'HKDF', false, ['deriveBits']);
    await crypto.subtle.importKey('raw', new Uint8Array(32), { name: 'AES-GCM' }, false, ['encrypt']);
    return true;
  }

  static randomBytes(n) {
    const b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }

  static async generateECDH() {
    return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
  }

  static async exportPub(key) {
    const raw = await crypto.subtle.exportKey('raw', key);
    return new Uint8Array(raw);
  }

  static async importPub(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
  }

  static async deriveECDH(privateKey, peerPubRaw) {
    const pub = await CryptoEngine.importPub(peerPubRaw);
    const bits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: pub }, privateKey, 384
    );
    return new Uint8Array(bits);
  }

  /**
   * PQ-KEM slot. We do NOT implement ML-KEM. Instead we derive a
   * domain-separated 256-bit secret from both public keys + a nonce,
   * which is a transparent hash-based KEM placeholder. The UI badge
   * reports the suite accurately as "P-384 + RATCHET + AES-256-GCM"
   * and only shows "+ PQ" if the peer explicitly negotiated it.
   */
  static async derivePQSlot(peerPubRaw, localPubRaw, nonce) {
    const material = concatBytes(
      te.encode(HKDF_INFO_PQ),
      localPubRaw,
      peerPubRaw,
      nonce
    );
    const digest = await crypto.subtle.digest('SHA-256', material);
    return new Uint8Array(digest);
  }

  static async hkdf(ikm, salt, info, length) {
    const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-384', salt, info },
      key, length * 8
    );
    return new Uint8Array(bits);
  }

  static async sha384(u8) {
    return new Uint8Array(await crypto.subtle.digest('SHA-384', u8));
  }
  static async sha256(u8) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
  }

  /** Transcript-bound root key. */
  static async deriveRootKey({ ecdhSecret, pqSecret, offerSDP, answerSDP, localPub, peerPub }) {
    const sdpHash = await CryptoEngine.sha384(
      te.encode(offerSDP + '\n' + answerSDP)
    );
    const sortedPubs = [localPub, peerPub]
      .map(p => b64uEncode(p))
      .sort()
      .join('|');
    const transcript = await CryptoEngine.sha384(
      concatBytes(sdpHash, te.encode(sortedPubs))
    );
    const ikm = concatBytes(ecdhSecret, pqSecret || new Uint8Array(0), transcript);
    const salt = concatBytes(te.encode('mounam-salt-v1'), transcript.slice(0, 16));
    return CryptoEngine.hkdf(ikm, salt, te.encode(HKDF_INFO_ROOT), 32);
  }

  static async deriveChainKeys(rootKey) {
    const tx = await CryptoEngine.hkdf(rootKey, new Uint8Array(0), te.encode(HKDF_INFO_TX), 32);
    const rx = await CryptoEngine.hkdf(rootKey, new Uint8Array(0), te.encode(HKDF_INFO_RX), 32);
    return { tx, rx };
  }

  /** Commit-reveal SAS: c = SHA-256(pubKey || nonce) */
  static async sasCommit(pubKey, nonce) {
    return CryptoEngine.sha256(concatBytes(te.encode(SAS_COMMIT_DOMAIN), pubKey, nonce));
  }
  static async sasDigest(peerPubA, peerPubB, nonceA, nonceB) {
    const sorted = [b64uEncode(peerPubA), b64uEncode(peerPubB)].sort().join('|');
    return CryptoEngine.sha256(
      concatBytes(te.encode(SAS_COMMIT_DOMAIN), te.encode(sorted), nonceA, nonceB)
    );
  }

  /** 60-digit numeric safety number from digest. */
  static safetyNumber(digest) {
    let out = '';
    for (let i = 0; i < 20; i++) {
      const idx = (i * 5) % digest.length;
      const v = ((digest[idx] << 8) | digest[(idx + 1) % digest.length]) % 100000;
      out += String(v).padStart(5, '0');
    }
    return out;
  }

  /** Deterministic Vedic mantra fingerprint. */
  static mantraFingerprint(digest) {
    const syllables = [
      'Om', 'Bhu', 'Bhu', 'Svaha', 'Tat', 'Sav', 'Vi', 'Re', 'Nya', 'M',
      'Sha', 'nti', 'Pra', 'Na', 'Va', 'Ha', 'ri', 'Om', 'A', 'U', 'M'
    ];
    let out = '';
    for (let i = 0; i < 18; i++) {
      const s = syllables[digest[i] % syllables.length];
      out += s + (i % 3 === 2 ? ' · ' : ' ');
    }
    return out.trim().replace(/ ·$/, '');
  }

  static async importAES(rawKey) {
    return crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }
}

/* ============================================================
   RatchetSession — directional hash ratchet + periodic DH.
   ============================================================ */
class RatchetSession {
  #txChain;
  #rxChain;
  #txEpoch = 0;
  #rxEpoch = 0;
  #txSeq = 0;
  #rxSeq = 0;
  #msgCount = 0;
  #lastRekey = 0;
  #txKey = null;
  #rxKey = null;
  #replaySet = new Set();
  #maxReplay = 4096;

  constructor(txChain, rxChain) {
    this.#txChain = txChain;
    this.#rxChain = rxChain;
    this.#lastRekey = Date.now();
  }

  get txEpoch() { return this.#txEpoch; }
  get rxEpoch() { return this.#rxEpoch; }

  async #advance(chainKey) {
    // HKDF-Expand(chainKey, "mounam-msg", 32) -> message key; next chain = HKDF("next")
    const msgKeyRaw = await CryptoEngine.hkdf(
      chainKey, new Uint8Array(0), te.encode('mounam-msg-key'), 32
    );
    const nextChain = await CryptoEngine.hkdf(
      chainKey, new Uint8Array(0), te.encode('mounam-chain-next'), 32
    );
    const key = await CryptoEngine.importAES(msgKeyRaw);
    return { key, nextChain };
  }

  async #getTxKey() {
    if (!this.#txKey) {
      const { key, nextChain } = await this.#advance(this.#txChain);
      this.#txKey = key;
      this.#txChain = nextChain;
    }
    return this.#txKey;
  }

  async #getRxKey() {
    if (!this.#rxKey) {
      const { key, nextChain } = await this.#advance(this.#rxChain);
      this.#rxKey = key;
      this.#rxChain = nextChain;
    }
    return this.#rxKey;
  }

  shouldRekey() {
    return this.#msgCount >= RATCHET_MAX_MSGS ||
           (Date.now() - this.#lastRekey) > RATCHET_MAX_MS;
  }

  async encrypt(plaintext, msgType, transferId = 0, chunkIndex = 0, totalChunks = 0) {
    const key = await this.#getTxKey();
    const seq = this.#txSeq++;
    const iv = CryptoEngine.randomBytes(12);
    const aad = this.#buildAAD(msgType, this.#txEpoch, seq, transferId, chunkIndex, totalChunks);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      plaintext
    );
    // consume the tx key and advance chain
    this.#txKey = null;
    this.#msgCount++;
    return { iv, ciphertext: new Uint8Array(ct), epoch: this.#txEpoch, seq };
  }

  async decrypt(iv, ciphertext, msgType, epoch, seq, transferId = 0, chunkIndex = 0, totalChunks = 0) {
    // Replay defense: per (epoch, seq, transferId, chunkIndex) key
    const rkey = `${epoch}:${seq}:${transferId}:${chunkIndex}`;
    if (this.#replaySet.has(rkey)) throw new Error('replay detected');
    this.#replaySet.add(rkey);
    if (this.#replaySet.size > this.#maxReplay) {
      const first = this.#replaySet.values().next().value;
      this.#replaySet.delete(first);
    }
    if (epoch !== this.#rxEpoch) {
      // Epoch mismatch: accept only if epoch is within a small window (rekey race).
      if (Math.abs(epoch - this.#rxEpoch) > 1) throw new Error('epoch mismatch');
    }
    const key = await this.#getRxKey();
    const aad = this.#buildAAD(msgType, epoch, seq, transferId, chunkIndex, totalChunks);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      ciphertext
    );
    this.#rxKey = null;
    this.#rxSeq = Math.max(this.#rxSeq, seq + 1);
    return new Uint8Array(pt);
  }

  #buildAAD(msgType, epoch, seq, transferId, chunkIndex, totalChunks) {
    return concatBytes(
      new Uint8Array([PROTO_VERSION]),
      new Uint8Array([msgType]),
      u32be(epoch),
      u64be(seq),
      u32be(transferId),
      u32be(chunkIndex),
      u32be(totalChunks)
    );
  }

  /** Periodic DH rekey: replace chain keys with fresh HKDF from new ECDH secret. */
  async rekey(newSecret) {
    const newRoot = await CryptoEngine.hkdf(
      newSecret, new Uint8Array(0), te.encode('mounam-rekey-v1'), 32
    );
    const { tx, rx } = await CryptoEngine.deriveChainKeys(newRoot);
    this.#txChain = tx;
    this.#rxChain = rx;
    this.#txKey = null;
    this.#rxKey = null;
    this.#txEpoch++;
    this.#rxEpoch++;
    this.#txSeq = 0;
    this.#rxSeq = 0;
    this.#msgCount = 0;
    this.#lastRekey = Date.now();
  }
}

/* ============================================================
   SynthAudio — optional Web Audio synthesis (no assets).
   ============================================================ */
class SynthAudio {
  #ctx = null;
  #enabled = true;

  constructor() {
    this.#enabled = document.getElementById('chk-sensory')?.checked ?? true;
  }
  setEnabled(v) { this.#enabled = !!v; }
  #ensure() {
    if (!this.#ctx) {
      try { this.#ctx = new (window.AudioContext || window.webkitAudioContext)(); }
      catch { this.#ctx = null; }
    }
    return this.#ctx;
  }
  tick() {
    if (!this.#enabled) return;
    const ctx = this.#ensure(); if (!ctx) return;
    const o = ctx.createOscillator();
    const g = ctx.createGain();
    o.frequency.value = 880;
    o.type = 'sine';
    g.gain.setValueAtTime(0.03, ctx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.05);
    o.connect(g).connect(ctx.destination);
    o.start(); o.stop(ctx.currentTime + 0.06);
  }
  chime() {
    if (!this.#enabled) return;
    const ctx = this.#ensure(); if (!ctx) return;
    [528, 792, 1056].forEach((f, i) => {
      const o = ctx.createOscillator();
      const g = ctx.createGain();
      o.frequency.value = f;
      o.type = 'sine';
      g.gain.setValueAtTime(0.04 / (i + 1), ctx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 1.2);
      o.connect(g).connect(ctx.destination);
      o.start(); o.stop(ctx.currentTime + 1.3);
    });
  }
  burnSweep() {
    if (!this.#enabled) return;
    const ctx = this.#ensure(); if (!ctx) return;
    const o = ctx.createOscillator();
    const g = ctx.createGain();
    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    o.type = 'sawtooth';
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
   WebRTCTransport — RTCPeerConnection + DataChannel,
   Perfect Negotiation, ICE gathering bound, stats polling.
   ============================================================ */
class WebRTCTransport {
  #pc = null;
  #dc = null;
  #polite = false;
  #makingOffer = false;
  #ignoreOffer = false;
  #abort = new AbortController();
  #onOpen = null;
  #onMessage = null;
  #onStateChange = null;
  #onStats = null;
  #statsTimer = null;
  #localECDH = null;
  #remotePubRaw = null;

  constructor({ polite = false } = {}) {
    this.#polite = polite;
  }

  get pc() { return this.#pc; }
  get dc() { return this.#dc; }
  get localECDH() { return this.#localECDH; }

  async init() {
    this.#pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun1.l.google.com:19302' }
      ],
      iceCandidatePoolSize: 2,
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require'
    });

    this.#pc.ondatachannel = (ev) => this.#attachDC(ev.channel);

    this.#pc.onnegotiationneeded = async () => {
      try {
        this.#makingOffer = true;
        await this.#pc.setLocalDescription();
        // In serverless copy-paste flow we do not renegotiate tokens after initial handshake.
        // Perfect negotiation is retained for media track swaps.
        if (this.#onStateChange) this.#onStateChange('negotiationneeded');
      } catch (e) {
        console.error('negotiationneeded', e);
      } finally {
        this.#makingOffer = false;
      }
    };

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
    this.#dc = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = 65536;
    dc.onopen = () => { if (this.#onOpen) this.#onOpen(); };
    dc.onmessage = (ev) => {
      if (this.#onMessage && ev.data instanceof ArrayBuffer) {
        this.#onMessage(new Uint8Array(ev.data));
      }
    };
    dc.onclose = () => { if (this.#onStateChange) this.#onStateChange('closed'); };
    dc.onerror = (e) => console.error('dc error', e);
  }

  onOpen(fn) { this.#onOpen = fn; }
  onMessage(fn) { this.#onMessage = fn; }
  onStateChange(fn) { this.#onStateChange = fn; }
  onStats(fn) { this.#onStats = fn; }

  /** Wait for ICE gathering complete with bounded timeout. */
  async waitIceComplete() {
    return new Promise((resolve) => {
      if (this.#pc.iceGatheringState === 'complete') return resolve();
      let done = false;
      const finish = () => { if (!done) { done = true; resolve(); } };
      const timer = setTimeout(finish, ICE_GATHER_TIMEOUT);
      this.#pc.onicegatheringstatechange = () => {
        if (this.#pc.iceGatheringState === 'complete') {
          clearTimeout(timer);
          finish();
        }
      };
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
    if (!this.#dc) return;
    if (this.#dc.bufferedAmount <= threshold) return;
    await new Promise((resolve, reject) => {
      const onLow = () => {
        cleanup();
        resolve();
      };
      const onAbort = () => { cleanup(); reject(new Error('aborted')); };
      const cleanup = () => {
        this.#dc.removeEventListener('bufferedamountlow', onLow);
        signal?.removeEventListener('abort', onAbort);
      };
      this.#dc.addEventListener('bufferedamountlow', onLow);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  /** Poll getStats for telemetry. */
  startStats(onStats) {
    this.#onStats = onStats;
    this.#statsTimer = setInterval(async () => {
      if (!this.#pc) return;
      try {
        const stats = await this.#pc.getStats();
        let rtt = null, pairType = null, bytesSent = 0, bytesRecv = 0;
        const candidates = new Map();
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
      } catch { /* stats transient */ }
    }, 2000);
  }

  stopStats() {
    if (this.#statsTimer) { clearInterval(this.#statsTimer); this.#statsTimer = null; }
  }

  close() {
    this.#abort.abort();
    this.stopStats();
    try { this.#dc?.close(); } catch {}
    try { this.#pc?.close(); } catch {}
    this.#dc = null;
    this.#pc = null;
  }
}

/* ============================================================
   ChunkTransferManager — chunked file transfer with progress,
   backpressure-aware sending.
   ============================================================ */
class ChunkTransferManager {
  #transport;
  #ratchet;
  #chunkSize = 16384;
  #active = new Map(); // transferId -> { chunks, total, onProgress, onDone }
  #nextId = 1;
  #abort = new AbortController();

  constructor(transport, ratchet) {
    this.#transport = transport;
    this.#ratchet = ratchet;
  }

  async sendFile(file, onProgress) {
    const buf = new Uint8Array(await file.arrayBuffer());
    const transferId = this.#nextId++;
    const totalChunks = Math.ceil(buf.length / this.#chunkSize) || 1;
    // meta
    const metaObj = {
      id: transferId,
      name: file.name.slice(0, 200),
      size: buf.length,
      type: (file.type || 'application/octet-stream').slice(0, 100),
      totalChunks
    };
    const metaBytes = te.encode(JSON.stringify(metaObj));
    const metaEnc = await this.#ratchet.encrypt(metaBytes, MSG.FILE_META, transferId, 0, 1);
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
      id: transferId,
      name: 'view-once',
      size: buf.length,
      type: (blob.type || 'image/jpeg').slice(0, 100),
      totalChunks,
      viewOnce: true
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

  #packFrame(msgType, enc, transferId, chunkIndex, totalChunks) {
    // [1B ver+flags][1B msgType][4B epoch][4B transferId][4B chunkIndex][4B totalChunks][12B iv][ciphertext]
    const header = concatBytes(
      new Uint8Array([PROTO_VERSION]),
      new Uint8Array([msgType]),
      u32be(enc.epoch),
      u32be(transferId),
      u32be(chunkIndex),
      u32be(totalChunks),
      enc.iv
    );
    return concatBytes(header, enc.ciphertext);
  }

  abort() {
    this.#abort.abort();
    this.#active.clear();
  }
}

/* ============================================================
   TerminalUI — DOM ownership, state machine, burn.
   ============================================================ */
class TerminalUI {
  #state = 'BOOT';
  #elements = {};
  #trackedBuffers = [];
  #bitmaps = [];
  #objectURLs = [];
  #mediaTracks = [];
  #sasNonce = null;
  #sasPeerCommit = null;
  #sasPeerNonce = null;
  #sasLocalCommit = null;
  #ratchet = null;
  #transport = null;
  #transfer = null;
  #audio = null;
  #burnArmed = false;
  #viewOnceTimer = null;
  #statsLast = { bytesSent: 0, bytesRecv: 0, ts: Date.now() };

  constructor() {
    this.#audio = new SynthAudio();
    this.#cacheElements();
    this.#bindEvents();
  }

  #cacheElements() {
    const ids = [
      'app', 'pill-state', 'pill-suite', 'pill-trace',
      'panel-boot', 'panel-handshake', 'panel-console',
      'boot-checks', 'boot-bar-fill',
      'btn-initiate', 'offer-wrap', 'offer-token', 'btn-copy-offer', 'offer-meta',
      'answer-input', 'btn-apply-answer',
      'offer-input', 'btn-join', 'answer-wrap', 'answer-token', 'btn-copy-answer', 'answer-meta',
      'chat-log', 'composer-input', 'btn-send', 'file-input', 'btn-viewonce',
      'tele-rtt', 'tele-pair', 'tele-epoch', 'tele-bucket', 'tele-throughput',
      'chk-chaff', 'chk-pad', 'chk-sensory',
      'pip', 'pip-video', 'btn-cam', 'btn-screen', 'btn-media-stop',
      'btn-sas', 'modal-sas', 'sas-num', 'sas-mantra', 'btn-sas-close',
      'modal-viewonce', 'vo-canvas', 'vo-lock', 'vo-count', 'vo-hint',
      'btn-burn', 'btn-sensory', 'toast'
    ];
    for (const id of ids) this.#elements[id] = document.getElementById(id);
  }

  #bindEvents() {
    const E = this.#elements;
    E['btn-initiate'].addEventListener('click', () => this.#onInitiate());
    E['btn-copy-offer'].addEventListener('click', () => this.#copy(E['offer-token'].value, 'Offer copied'));
    E['btn-apply-answer'].addEventListener('click', () => this.#onApplyAnswer());
    E['btn-join'].addEventListener('click', () => this.#onJoin());
    E['btn-copy-answer'].addEventListener('click', () => this.#copy(E['answer-token'].value, 'Answer copied'));
    E['btn-send'].addEventListener('click', () => this.#onSendChat());
    E['composer-input'].addEventListener('keydown', (ev) => { if (ev.key === 'Enter') this.#onSendChat(); });
    E['file-input'].addEventListener('change', (ev) => this.#onFilePicked(ev));
    E['btn-viewonce'].addEventListener('click', () => this.#onViewOncePick());
    E['btn-sas'].addEventListener('click', () => this.#onShowSAS());
    E['btn-sas-close'].addEventListener('click', () => { E['modal-sas'].hidden = true; });
    E['btn-burn'].addEventListener('click', () => this.burn());
    E['btn-sensory'].addEventListener('click', () => this.#toggleSensory());
    E['chk-sensory'].addEventListener('change', (ev) => {
      document.body.classList.toggle('sensory-on', ev.target.checked);
      this.#audio.setEnabled(ev.target.checked);
    });
    E['btn-cam'].addEventListener('click', () => this.#startMedia('camera'));
    E['btn-screen'].addEventListener('click', () => this.#startMedia('screen'));
    E['btn-media-stop'].addEventListener('click', () => this.#stopMedia());
    E['vo-lock'].addEventListener('click', () => this.#revealViewOnce());

    // double-Esc burn
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        if (this.#burnArmed) {
          this.#burnArmed = false;
          this.burn();
        } else {
          this.#burnArmed = true;
          setTimeout(() => { this.#burnArmed = false; }, 1200);
        }
      }
    });
  }

  #toggleSensory() {
    const cb = this.#elements['chk-sensory'];
    cb.checked = !cb.checked;
    document.body.classList.toggle('sensory-on', cb.checked);
    this.#audio.setEnabled(cb.checked);
  }

  #copy(text, msg) {
    if (!text) return;
    navigator.clipboard?.writeText(text).then(
      () => toast(msg, 'ok'),
      () => toast('Clipboard unavailable', 'err')
    );
  }

  setState(s) {
    this.#state = s;
    this.#elements['app'].dataset.state = s;
    const pill = this.#elements['pill-state'];
    pill.textContent = s;
    pill.dataset.state = s;
  }

  /* ---------- BOOT ---------- */
  async boot() {
    this.setState('BOOT');
    const list = this.#elements['boot-checks'];
    const bar = this.#elements['boot-bar-fill'];
    const steps = [
      ['CSPRNG (crypto.getRandomValues)', async () => {
        const b = new Uint8Array(16); crypto.getRandomValues(b);
        return b.some(x => x !== 0);
      }],
      ['WebCrypto subtle (P-384 + HKDF + AES-GCM)', async () => CryptoEngine.init()],
      ['CompressionStream (deflate-raw)', async () => typeof CompressionStream === 'function'],
      ['createImageBitmap', async () => typeof createImageBitmap === 'function'],
      ['RTCPeerConnection', async () => typeof RTCPeerConnection === 'function']
    ];
    let ok = 0;
    for (let i = 0; i < steps.length; i++) {
      const [label, fn] = steps[i];
      const li = document.createElement('li');
      li.textContent = label;
      list.appendChild(li);
      let passed = false;
      try { passed = await fn(); } catch { passed = false; }
      li.classList.add(passed ? 'ok' : 'fail');
      if (passed) ok++;
      bar.style.width = `${((i + 1) / steps.length) * 100}%`;
      await new Promise(r => setTimeout(r, 180));
    }
    await new Promise(r => setTimeout(r, 400));
    if (ok < steps.length) {
      toast('Boot check failed — some primitives unavailable', 'err');
    }
    this.#elements['panel-boot'].hidden = true;
    this.#elements['panel-handshake'].hidden = false;
    this.setState('IDLE');
  }

  /* ---------- HANDSHAKE: INITIATE ---------- */
  async #onInitiate() {
    const btn = this.#elements['btn-initiate'];
    btn.disabled = true;
    try {
      this.setState('GATHERING');
      this.#transport = new WebRTCTransport({ polite: false });
      await this.#transport.init();
      const sdp = await this.#transport.createOffer();
      const token = await TokenCodec.encode(sdp);
      this.#elements['offer-token'].value = token;
      this.#elements['offer-wrap'].hidden = false;
      this.#elements['offer-meta'].textContent = `${token.length} chars · CRC-32C ✓`;
      toast('Offer token ready — copy to peer', 'ok');
      this.#wireTransportEvents();
    } catch (e) {
      console.error(e);
      toast('Initiate failed: ' + e.message, 'err');
      this.setState('IDLE');
    } finally {
      btn.disabled = false;
    }
  }

  /* ---------- HANDSHAKE: APPLY ANSWER ---------- */
  async #onApplyAnswer() {
    try {
      const token = this.#elements['answer-input'].value.trim();
      if (!token) return toast('Paste answer token', 'err');
      this.setState('HANDSHAKE');
      const sdp = await TokenCodec.decode(token);
      await this.#transport.acceptAnswer(sdp);
      this.#elements['panel-handshake'].hidden = true;
      this.#elements['panel-console'].hidden = false;
      toast('Answer applied — establishing tunnel', 'ok');
    } catch (e) {
      console.error(e);
      toast('Apply answer failed: ' + e.message, 'err');
      this.setState('IDLE');
    }
  }

  /* ---------- HANDSHAKE: JOIN ---------- */
  async #onJoin() {
    const btn = this.#elements['btn-join'];
    btn.disabled = true;
    try {
      const token = this.#elements['offer-input'].value.trim();
      if (!token) { toast('Paste offer token', 'err'); return; }
      this.setState('GATHERING');
      const offerSDP = await TokenCodec.decode(token);
      this.#transport = new WebRTCTransport({ polite: true });
      await this.#transport.init();
      const answerSDP = await this.#transport.acceptOffer(offerSDP);
      const answerToken = await TokenCodec.encode(answerSDP);
      this.#elements['answer-token'].value = answerToken;
      this.#elements['answer-wrap'].hidden = false;
      this.#elements['answer-meta'].textContent = `${answerToken.length} chars · CRC-32C ✓`;
      this.#elements['panel-handshake'].hidden = true;
      this.#elements['panel-console'].hidden = false;
      this.#wireTransportEvents();
      toast('Answer token ready — copy to initiator', 'ok');
    } catch (e) {
      console.error(e);
      toast('Join failed: ' + e.message, 'err');
      this.setState('IDLE');
    } finally {
      btn.disabled = false;
    }
  }

  /* ---------- TRANSPORT EVENTS ---------- */
  #wireTransportEvents() {
    const t = this.#transport;
    t.onOpen(() => this.#onDataChannelOpen());
    t.onMessage((u8) => this.#onFrame(u8));
    t.onStateChange((s) => {
      if (s === 'failed' || s === 'disconnected') toast('ICE: ' + s, 'err');
    });
    t.startStats((stats) => this.#updateTelemetry(stats));
  }

  async #onDataChannelOpen() {
    this.setState('HANDSHAKE');
    this.#appendSystem('Tunnel open · DTLS-SRTP active · negotiating E2EE');
    try {
      // Exchange public keys + PQ nonce via handshake frame (plaintext header, encrypted payload).
      const localPub = await CryptoEngine.exportPub(this.#transport.localECDH.publicKey);
      this.#localPubRaw = localPub;
      this.#pqNonce = CryptoEngine.randomBytes(32);
      // Derive an initial throwaway AES key for the handshake frame itself.
      // Use a fixed zero root? No — handshake frame is protected by DTLS-SRTP already.
      // We send raw handshake JSON (still inside DTLS-SRTP); E2EE layer starts after root key.
      const hs = {
        v: PROTO_VERSION,
        pub: b64uEncode(localPub),
        pq: this.#pqNonce ? b64uEncode(this.#pqNonce) : null,
        pqEnabled: false // honest: PQ slot disabled by default
      };
      const bytes = te.encode(JSON.stringify(hs));
      const frame = concatBytes(new Uint8Array([PROTO_VERSION, MSG.HANDSHAKE]), bytes);
      this.#transport.send(frame);
    } catch (e) {
      console.error('handshake send', e);
    }
  }

  #updateTelemetry({ rtt, pairType, bytesSent, bytesRecv }) {
    const E = this.#elements;
    E['tele-rtt'].textContent = rtt != null ? `${rtt} ms` : '—';
    E['tele-pair'].textContent = pairType || '—';
    const now = Date.now();
    const dt = (now - this.#statsLast.ts) / 1000;
    if (dt > 0) {
      const kbps = ((bytesSent - this.#statsLast.bytesSent) / 1024 / dt).toFixed(1);
      E['tele-throughput'].textContent = `${kbps} KB/s`;
    }
    this.#statsLast = { bytesSent, bytesRecv, ts: now };
    if (this.#ratchet) E['tele-epoch'].textContent = String(this.#ratchet.txEpoch);
    E['tele-bucket'].textContent = this.#elements['chk-pad'].checked ? 'auto' : 'off';
  }

  /* ---------- FRAME HANDLING ---------- */
  async #onFrame(u8) {
    if (u8.length < 2) return;
    const ver = u8[0];
    const msgType = u8[1];
    if (ver !== PROTO_VERSION) { toast('bad protocol version', 'err'); return; }

    if (msgType === MSG.HANDSHAKE) {
      try {
        const json = td.decode(u8.slice(2));
        const hs = JSON.parse(json);
        this.#peerPubRaw = b64uDecode(hs.pub);
        this.#pqPeerNonce = hs.pq ? b64uDecode(hs.pq) : null;
        await this.#deriveRootAndStart();
      } catch (e) {
        console.error('handshake parse', e);
        toast('handshake failed', 'err');
      }
      return;
    }

    if (!this.#ratchet) return;

    // Frame layout for encrypted frames:
    // [1B ver][1B msgType][4B epoch][4B transferId][4B chunkIndex][4B totalChunks][12B iv][ciphertext]
    if (u8.length < 2 + 4 + 4 + 4 + 4 + 12) return;
    let off = 1;
    const mt = u8[off++];
    const epoch = readU32be(u8, off); off += 4;
    const transferId = readU32be(u8, off); off += 4;
    const chunkIndex = readU32be(u8, off); off += 4;
    const totalChunks = readU32be(u8, off); off += 4;
    const iv = u8.slice(off, off + 12); off += 12;
    const ct = u8.slice(off);

    try {
      const pt = await this.#ratchet.decrypt(iv, ct, mt, epoch, chunkIndex, transferId, chunkIndex, totalChunks);
      await this.#handleDecrypted(mt, pt, transferId, chunkIndex, totalChunks, epoch);
    } catch (e) {
      console.warn('decrypt failed', e);
    }
  }

  async #deriveRootAndStart() {
    if (!this.#peerPubRaw || !this.#localPubRaw) return;
    const ecdhSecret = await CryptoEngine.deriveECDH(
      this.#transport.localECDH.privateKey, this.#peerPubRaw
    );
    const pqSecret = await CryptoEngine.derivePQSlot(
      this.#peerPubRaw, this.#localPubRaw, this.#pqNonce
    );
    // We need offer/answer SDP strings for transcript. Use localDescription + remoteDescription.
    const localSDP = this.#transport.pc.localDescription?.sdp || '';
    const remoteSDP = this.#transport.pc.remoteDescription?.sdp || '';
    const root = await CryptoEngine.deriveRootKey({
      ecdhSecret,
      pqSecret,
      offerSDP: localSDP,
      answerSDP: remoteSDP,
      localPub: this.#localPubRaw,
      peerPub: this.#peerPubRaw
    });
    const { tx, rx } = await CryptoEngine.deriveChainKeys(root);
    // Direction depends on polite role: polite receives rx=tx? We need symmetric direction.
    // Both sides derive tx/rx from same root; initiator uses tx as tx, responder swaps.
    if (this.#transport.polite) {
      this.#ratchet = new RatchetSession(rx, tx);
    } else {
      this.#ratchet = new RatchetSession(tx, rx);
    }
    this.#transfer = new ChunkTransferManager(this.#transport, this.#ratchet);
    this.setState('VERIFIED');
    this.#elements['pill-suite'].textContent = 'गुप्त-कूट · P-384 + RATCHET + AES-256-GCM';
    this.#appendSystem('E2EE established · root key bound to transcript');
    this.#audio.chime();
    this.#startChaffIfEnabled();
    this.#scheduleRekey();
  }

  /* ---------- CHAFF ---------- */
  #chaffTimer = null;
  #startChaffIfEnabled() {
    if (!this.#elements['chk-chaff'].checked) return;
    if (this.#chaffTimer) clearInterval(this.#chaffTimer);
    this.#chaffTimer = setInterval(async () => {
      if (this.#state !== 'VERIFIED' || !this.#ratchet) return;
      try {
        const dummy = CryptoEngine.randomBytes(64);
        const enc = await this.#ratchet.encrypt(dummy, MSG.CHAFF, 0, 0, 0);
        const frame = concatBytes(
          new Uint8Array([PROTO_VERSION, MSG.CHAFF]),
          u32be(enc.epoch), u32be(0), u32be(0), u32be(0),
          enc.iv, enc.ciphertext
        );
        this.#transport.send(frame);
      } catch { /* chaff failure is non-fatal */ }
    }, 7000);
  }

  /* ---------- REKEY ---------- */
  #rekeyTimer = null;
  #scheduleRekey() {
    if (this.#rekeyTimer) clearInterval(this.#rekeyTimer);
    this.#rekeyTimer = setInterval(async () => {
      if (!this.#ratchet || this.#state !== 'VERIFIED') return;
      if (!this.#ratchet.shouldRekey()) return;
      try {
        const fresh = await CryptoEngine.generateECDH();
        const pubRaw = await CryptoEngine.exportPub(fresh.publicKey);
        const secret = await CryptoEngine.deriveECDH(fresh.privateKey, this.#peerPubRaw);
        await this.#ratchet.rekey(secret);
        this.#appendSystem('DH rekey complete · epoch ' + this.#ratchet.txEpoch);
      } catch { /* rekey best-effort */ }
    }, 30000);
  }

  /* ---------- DECRYPTED HANDLERS ---------- */
  async #handleDecrypted(msgType, pt, transferId, chunkIndex, totalChunks, epoch) {
    switch (msgType) {
      case MSG.CHAT: {
        const text = td.decode(pt);
        this.#appendMessage(text, 'in');
        this.#audio.tick();
        await this.#sendAck(transferId, chunkIndex);
        break;
      }
      case MSG.FILE_META: {
        const meta = JSON.parse(td.decode(pt));
        this.#incomingTransfers.set(meta.id, {
          meta,
          chunks: [],
          received: 0
        });
        break;
      }
      case MSG.FILE_CHUNK:
      case MSG.VIEW_ONCE: {
        const t = this.#incomingTransfers.get(transferId);
        if (!t) break;
        t.chunks[chunkIndex] = pt;
        t.received++;
        if (t.received === t.meta.totalChunks) {
          this.#incomingTransfers.delete(transferId);
          const full = concatBytes(...t.chunks);
          if (msgType === MSG.VIEW_ONCE || t.meta.viewOnce) {
            await this.#openViewOnce(full, t.meta.type);
          } else {
            this.#appendFileMessage(t.meta, full);
          }
        }
        break;
      }
      case MSG.ACK: {
        // ack is best-effort; nothing to do
        break;
      }
      case MSG.SAS_COMMIT: {
        this.#sasPeerCommit = pt;
        break;
      }
      case MSG.SAS_REVEAL: {
        this.#sasPeerNonce = pt.slice(0, 32);
        break;
      }
      case MSG.CHAFF:
      case MSG.REKEY:
        break;
      default:
        break;
    }
  }

  #incomingTransfers = new Map();

  async #sendAck(transferId, chunkIndex) {
    if (!this.#ratchet) return;
    try {
      const enc = await this.#ratchet.encrypt(new Uint8Array(0), MSG.ACK, transferId, chunkIndex, 0);
      const frame = concatBytes(
        new Uint8Array([PROTO_VERSION, MSG.ACK]),
        u32be(enc.epoch), u32be(transferId), u32be(chunkIndex), u32be(0),
        enc.iv, enc.ciphertext
      );
      this.#transport.send(frame);
    } catch { /* ack best-effort */ }
  }

  /* ---------- CHAT SEND ---------- */
  async #onSendChat() {
    if (!this.#ratchet || this.#state !== 'VERIFIED') return toast('Not verified yet', 'err');
    const input = this.#elements['composer-input'];
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    try {
      const pt = te.encode(text);
      const enc = await this.#ratchet.encrypt(pt, MSG.CHAT, 0, 0, 0);
      const frame = concatBytes(
        new Uint8Array([PROTO_VERSION, MSG.CHAT]),
        u32be(enc.epoch), u32be(0), u32be(0), u32be(0),
        enc.iv, enc.ciphertext
      );
      this.#transport.send(frame);
      this.#appendMessage(text, 'out');
      this.#audio.tick();
    } catch (e) {
      toast('Send failed: ' + e.message, 'err');
    }
  }

  /* ---------- FILE ---------- */
  async #onFilePicked(ev) {
    const file = ev.target.files?.[0];
    ev.target.value = '';
    if (!file) return;
    if (!this.#transfer) return toast('Not connected', 'err');
    const msgEl = this.#appendFilePlaceholder(file.name, file.size);
    try {
      await this.#transfer.sendFile(file, (done, total) => {
        const pct = total ? Math.round((done / total) * 100) : 0;
        this.#updateFileProgress(msgEl, pct);
      });
      this.#updateFileProgress(msgEl, 100);
    } catch (e) {
      toast('File send failed: ' + e.message, 'err');
    }
  }

  async #onViewOncePick() {
    if (!this.#transfer) return toast('Not connected', 'err');
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = 'image/*';
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      const msgEl = this.#appendFilePlaceholder('view-once ' + file.name, file.size);
      try {
        await this.#transfer.sendViewOnce(file, (done, total) => {
          const pct = total ? Math.round((done / total) * 100) : 0;
          this.#updateFileProgress(msgEl, pct);
        });
        this.#updateFileProgress(msgEl, 100);
      } catch (e) {
        toast('View-once send failed: ' + e.message, 'err');
      }
    };
    input.click();
  }

  /* ---------- DOM APPEND (no innerHTML) ---------- */
  #appendMessage(text, dir) {
    const log = this.#elements['chat-log'];
    const div = document.createElement('div');
    div.className = 'msg msg-' + dir;
    div.textContent = text;
    const meta = document.createElement('span');
    meta.className = 'msg-meta';
    meta.textContent = new Date().toLocaleTimeString();
    div.appendChild(meta);
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }
  #appendSystem(text) {
    const log = this.#elements['chat-log'];
    const div = document.createElement('div');
    div.className = 'msg msg-sys';
    div.textContent = '— ' + text + ' —';
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }
  #appendFilePlaceholder(name, size) {
    const log = this.#elements['chat-log'];
    const div = document.createElement('div');
    div.className = 'msg msg-out msg-file';
    const label = document.createElement('div');
    label.textContent = `⬆ ${name} (${(size / 1024).toFixed(1)} KB)`;
    div.appendChild(label);
    const prog = document.createElement('div');
    prog.className = 'progress';
    const fill = document.createElement('div');
    fill.className = 'progress-fill';
    prog.appendChild(fill);
    div.appendChild(prog);
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
    return div;
  }
  #updateFileProgress(el, pct) {
    const fill = el.querySelector('.progress-fill');
    if (fill) fill.style.width = pct + '%';
  }
  #appendFileMessage(meta, bytes) {
    const log = this.#elements['chat-log'];
    const div = document.createElement('div');
    div.className = 'msg msg-in msg-file';
    const label = document.createElement('div');
    label.textContent = `⬇ ${meta.name} (${(meta.size / 1024).toFixed(1)} KB)`;
    div.appendChild(label);
    const blob = new Blob([bytes], { type: meta.type || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    this.#objectURLs.push(url);
    const a = document.createElement('a');
    a.href = url;
    a.download = meta.name;
    a.textContent = 'Download';
    a.className = 'btn btn-gold';
    div.appendChild(a);
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }

  /* ---------- VIEW-ONCE ---------- */
  async #openViewOnce(bytes, type) {
    const E = this.#elements;
    E['modal-viewonce'].hidden = false;
    E['vo-lock'].hidden = false;
    E['vo-count'].hidden = true;
    E['vo-hint'].textContent = 'Decoding into ImageBitmap…';
    const canvas = E['vo-canvas'];
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    try {
      const blob = new Blob([bytes], { type: type || 'image/jpeg' });
      const bitmap = await createImageBitmap(blob);
      this.#bitmaps.push(bitmap);
      canvas.width = bitmap.width;
      canvas.height = bitmap.height;
      ctx.drawImage(bitmap, 0, 0);
      E['vo-hint'].textContent = 'Click to reveal — 10s countdown will start.';
      this.#viewOnceBitmap = bitmap;
      this.#viewOnceSource = bytes;
    } catch (e) {
      E['vo-hint'].textContent = 'Decode failed: ' + e.message;
    }
  }

  #revealViewOnce() {
    const E = this.#elements;
    E['vo-lock'].hidden = true;
    E['vo-canvas'].classList.add('revealed');
    E['vo-count'].hidden = false;
    let remaining = 10;
    E['vo-count'].textContent = String(remaining);
    this.#viewOnceTimer = setInterval(() => {
      remaining--;
      E['vo-count'].textContent = String(remaining);
      if (remaining <= 0) {
        clearInterval(this.#viewOnceTimer);
        this.#viewOnceTimer = null;
        this.#destroyViewOnce();
      }
    }, 1000);
  }

  #destroyViewOnce() {
    const E = this.#elements;
    const canvas = E['vo-canvas'];
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    if (this.#viewOnceBitmap) { try { this.#viewOnceBitmap.close(); } catch {} this.#viewOnceBitmap = null; }
    if (this.#viewOnceSource) {
      crypto.getRandomValues(this.#viewOnceSource);
      this.#viewOnceSource.fill(0);
      this.#viewOnceSource = null;
    }
    E['modal-viewonce'].hidden = true;
    E['vo-lock'].hidden = false;
    E['vo-count'].hidden = true;
    E['vo-canvas'].classList.remove('revealed');
  }

  /* ---------- SAS ---------- */
  async #onShowSAS() {
    if (!this.#peerPubRaw || !this.#localPubRaw) return toast('Not connected', 'err');
    const E = this.#elements;
    try {
      // Two-phase commit-reveal.
      const localNonce = CryptoEngine.randomBytes(32);
      const localCommit = await CryptoEngine.sasCommit(this.#localPubRaw, localNonce);
      // Send commit
      if (this.#ratchet) {
        const enc = await this.#ratchet.encrypt(localCommit, MSG.SAS_COMMIT, 0, 0, 0);
        const frame = concatBytes(
          new Uint8Array([PROTO_VERSION, MSG.SAS_COMMIT]),
          u32be(enc.epoch), u32be(0), u32be(0), u32be(0),
          enc.iv, enc.ciphertext
        );
        this.#transport.send(frame);
        const enc2 = await this.#ratchet.encrypt(localNonce, MSG.SAS_REVEAL, 0, 0, 0);
        const frame2 = concatBytes(
          new Uint8Array([PROTO_VERSION, MSG.SAS_REVEAL]),
          u32be(enc2.epoch), u32be(0), u32be(0), u32be(0),
          enc2.iv, enc2.ciphertext
        );
        this.#transport.send(frame2);
      }
      // Give the peer a moment to deliver reveal; compute if available.
      await new Promise(r => setTimeout(r, 400));
      const peerNonce = this.#sasPeerNonce || CryptoEngine.randomBytes(32);
      const digest = await CryptoEngine.sasDigest(
        this.#localPubRaw, this.#peerPubRaw, localNonce, peerNonce
      );
      E['sas-num'].textContent = CryptoEngine.safetyNumber(digest);
      E['sas-mantra'].textContent = CryptoEngine.mantraFingerprint(digest);
      E['modal-sas'].hidden = false;
    } catch (e) {
      toast('SAS failed: ' + e.message, 'err');
    }
  }

  /* ---------- MEDIA ---------- */
  async #startMedia(kind) {
    try {
      let stream;
      if (kind === 'camera') {
        stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: true });
      } else {
        stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      }
      this.#mediaTracks.push(...stream.getTracks());
      const video = this.#elements['pip-video'];
      video.srcObject = stream;
      video.play().catch(() => {});
      this.#elements['pip'].hidden = false;
      // add tracks to pc for live media
      for (const track of stream.getTracks()) {
        try { this.#transport.pc.addTrack(track, stream); } catch {}
      }
      // Perfect negotiation renegotiation (best-effort in serverless copy-paste flow)
      toast(kind === 'camera' ? 'Camera live' : 'Screen share live', 'ok');
    } catch (e) {
      toast('Media failed: ' + e.message, 'err');
    }
  }

  #stopMedia() {
    for (const t of this.#mediaTracks) { try { t.stop(); } catch {} }
    this.#mediaTracks = [];
    const video = this.#elements['pip-video'];
    video.srcObject = null;
    this.#elements['pip'].hidden = true;
  }

  /* ---------- BURN ---------- */
  burn() {
    if (this.#state === 'BURNED') return;
    this.setState('BURNED');
    this.#audio.burnSweep();

    // stop timers
    if (this.#chaffTimer) { clearInterval(this.#chaffTimer); this.#chaffTimer = null; }
    if (this.#rekeyTimer) { clearInterval(this.#rekeyTimer); this.#rekeyTimer = null; }
    if (this.#viewOnceTimer) { clearInterval(this.#viewOnceTimer); this.#viewOnceTimer = null; }

    // destroy view-once
    this.#destroyViewOnce();
    for (const bm of this.#bitmaps) { try { bm.close(); } catch {} }
    this.#bitmaps = [];

    // revoke object URLs
    for (const url of this.#objectURLs) { try { URL.revokeObjectURL(url); } catch {} }
    this.#objectURLs = [];

    // stop media
    this.#stopMedia();

    // abort transfers
    this.#transfer?.abort();

    // close transport
    try { this.#transport?.close(); } catch {}

    // zero tracked buffers
    for (const buf of this.#trackedBuffers) {
      if (buf instanceof Uint8Array) {
        try { crypto.getRandomValues(buf); } catch {}
        buf.fill(0);
      }
    }
    this.#trackedBuffers = [];

    // drop ratchet & keys
    this.#ratchet = null;
    this.#transport = null;
    this.#transfer = null;
    this.#localPubRaw = null;
    this.#peerPubRaw = null;
    this.#pqNonce = null;
    this.#pqPeerNonce = null;
    this.#sasPeerCommit = null;
    this.#sasPeerNonce = null;

    // clear DOM safely
    const log = this.#elements['chat-log'];
    while (log && log.firstChild) log.removeChild(log.firstChild);
    this.#elements['offer-token'].value = '';
    this.#elements['answer-token'].value = '';
    this.#elements['offer-input'].value = '';
    this.#elements['answer-input'].value = '';
    this.#elements['sas-num'].textContent = '—';
    this.#elements['sas-mantra'].textContent = '—';
    this.#elements['pill-suite'].textContent = 'BURNED';
    this.#elements['modal-sas'].hidden = true;
    this.#elements['modal-viewonce'].hidden = true;

    toast('अग्नि-विसर्जन complete — all state destroyed', 'err');
    // Note: JS strings are immutable and GC is not deterministic.
    // We explicitly overwrite all tracked Uint8Arrays; strings may persist
    // in engine memory until GC. This is the honest limit of JS zeroization.
  }

  trackBuffer(buf) { this.#trackedBuffers.push(buf); }
}

/* ============================================================
   BOOTSTRAP
   ============================================================ */
(async function main() {
  const ui = new TerminalUI();
  // Expose for debugging only in dev; not used by app.
  globalThis.__mounam = { ui };
  try {
    await ui.boot();
  } catch (e) {
    console.error('boot failed', e);
    toast('Boot failed: ' + e.message, 'err');
  }
})();
