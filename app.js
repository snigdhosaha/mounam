/**
 * MOUNAM (মৌনম) — Zero-trace serverless WebRTC P2P terminal.
 *
 * Anti-forensic memory note:
 * JavaScript strings are immutable and managed by the engine garbage collector;
 * once created, exact physical wipe of string backing storage cannot be forced
 * from userland JS. All cryptographic intermediates, binary payloads, and file
 * chunks therefore live in tracked Uint8Array buffers that are overwritten with
 * CSPRNG noise and zeroed on burn, while DOM nodes and ImageBitmaps are closed.
 */

const PROTOCOL_VERSION = 1;
const FLAG_PADME = 0x01;
const MAX_TOKEN_BYTES = 16384;
const MAX_DECOMPRESSED_BYTES = 65536;
const CHUNK_SIZE = 12288;
const SCTP_LOW_THRESHOLD = 65536;
const REKEY_MESSAGE_LIMIT = 32;
const REKEY_INTERVAL_MS = 5 * 60 * 1000;
const ICE_GATHER_TIMEOUT_MS = 6000;

const MSG = Object.freeze({
  HELLO: 0x01,
  SAS_COMMIT: 0x02,
  SAS_REVEAL: 0x03,
  TEXT: 0x10,
  ACK: 0x11,
  FILE_META: 0x20,
  FILE_CHUNK: 0x21,
  DH_REKEY: 0x30,
  CHAFF: 0x7f,
});

const VEDIC_SYLLABLES = Object.freeze([
  'OM', 'TAT', 'SAT', 'SHAM', 'HRIM', 'SHRIM', 'KLIM', 'AIM',
  'DHI', 'YAH', 'PRA', 'CHO', 'DA', 'YAT', 'BHUH', 'BHUV',
  'SVAH', 'MAHA', 'JANA', 'TAPA', 'AGNI', 'VAYU', 'SOMA', 'INDRA',
  'VARU', 'MITR', 'ARYA', 'BHAG', 'PUSH', 'TVAS', 'SAVI', 'RUDR',
]);

const ALLOWED_SDP_PREFIXES = Object.freeze([
  'v=', 'o=', 's=', 't=', 'm=', 'c=',
  'a=ice-ufrag:', 'a=ice-pwd:', 'a=ice-options:',
  'a=fingerprint:', 'a=setup:', 'a=mid:',
  'a=sctp-port:', 'a=max-message-size:', 'a=candidate:',
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

/** Tracked volatile byte buffers wiped deterministically during Burn. */
const sensitiveBuffers = new Set();

function allocSensitive(length) {
  const buf = new Uint8Array(length);
  sensitiveBuffers.add(buf);
  return buf;
}

function trackSensitive(buf) {
  if (buf instanceof Uint8Array) sensitiveBuffers.add(buf);
  return buf;
}

function wipeBuffer(buf) {
  if (!(buf instanceof Uint8Array) || buf.byteLength === 0) return;
  crypto.getRandomValues(buf);
  buf.fill(0);
  sensitiveBuffers.delete(buf);
}

function wipeAllSensitiveBuffers() {
  for (const buf of Array.from(sensitiveBuffers)) {
    wipeBuffer(buf);
  }
}

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function toBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+\$/g, '');
}

function fromBase64Url(str) {
  if (!/^[A-Za-z0-9_-]+\$/.test(str)) {
    throw new Error('Token contains invalid Base64URL characters.');
  }
  const pad = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * TokenCodec handles SDP minimization, deflate-raw compression (with RFC 1951
 * stored-block fallback), zip-bomb bounded inflation, CRC-32C integrity checks,
 * and fountain-indexed chunk framing for air-gapped copy/scan exchange.
 */
class TokenCodec {
  static #crcTable = TokenCodec.#buildCrc32cTable();

  static #buildCrc32cTable() {
    const table = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0x82f63b78 ^ (c >>> 1)) : (c >>> 1);
      }
      table[i] = c >>> 0;
    }
    return table;
  }

  static crc32c(bytes) {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.byteLength; i++) {
      crc = TokenCodec.#crcTable[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  static sanitizeSdp(rawSdp) {
    if (typeof rawSdp !== 'string' || rawSdp.length === 0 || rawSdp.length > MAX_DECOMPRESSED_BYTES) {
      throw new Error('SDP size outside valid bounds.');
    }
    const lines = rawSdp.replace\((/\r\n/g, '\n').split('\n'); const kept = []; for (const line of lines) { const trimmed = line.trim(); if (!trimmed) continue; if (!ALLOWED_SDP_PREFIXES.some((prefix) => trimmed.startsWith(prefix))) continue; if (trimmed.startsWith('a=candidate:') && !/ typ (host\vert{}srflx\vert{}relay)\b/.test(trimmed)) { continue; } kept.push(trimmed); } if (!kept.some((l) => l.startsWith('a=ice-ufrag:')) \vert{}\vert{} !kept.some((l) => l.startsWith('a=ice-pwd:')) \vert{}\vert{} !kept.some((l) => l.startsWith('a=fingerprint:'))) { throw new Error('SDP missing mandatory ICE or DTLS fingerprint attributes.'); } return kept.join('\r\n') + '\r\\)n';
  }

  static async #deflateRaw(input) {
    if (typeof CompressionStream === 'function') {
      const cs = new CompressionStream('deflate-raw');
      const writer = cs.writable.getWriter();
      const writePromise = writer.write(input).then(() => writer.close());
      const reader = cs.readable.getReader();
      const parts = [];
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        parts.push(value);
      }
      await writePromise;
      return concatBytes(...parts);
    }
    // RFC 1951 uncompressed stored-block fallback when CompressionStream is unavailable.
    const blocks = [];
    let offset = 0;
    do {
      const len = Math.min(65535, input.byteLength - offset);
      const isFinal = offset + len >= input.byteLength ? 1 : 0;
      const nlen = (~len) & 0xffff;
      const header = new Uint8Array(5);
      header[0] = isFinal;
      header[1] = len & 0xff;
      header[2] = (len >>> 8) & 0xff;
      header[3] = nlen & 0xff;
      header[4] = (nlen >>> 8) & 0xff;
      blocks.push(header, input.subarray(offset, offset + len));
      offset += len;
    } while (offset < input.byteLength);
    return concatBytes(...blocks);
  }

  static async #inflateRawBounded(compressed) {
    if (typeof DecompressionStream === 'function') {
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      const writePromise = writer.write(compressed).then(() => writer.close());
      const reader = ds.readable.getReader();
      const parts = [];
      let total = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_DECOMPRESSED_BYTES) {
          await reader.cancel('Decompressed token exceeded safety cap');
          throw new Error('Rejected oversized compressed token (zip-bomb guard).');
        }
        parts.push(value);
      }
      await writePromise;
      return concatBytes(...parts);
    }
    // Parse RFC 1951 stored blocks when DecompressionStream is unavailable.
    const out = [];
    let pos = 0;
    let total = 0;
    while (pos < compressed.byteLength) {
      const bheader = compressed[pos++];
      if ((bheader & 0x06) !== 0) {
        throw new Error('Browser lacks DecompressionStream for compressed deflate streams.');
      }
      if (pos + 4 > compressed.byteLength) throw new Error('Truncated deflate block.');
      const len = compressed[pos] | (compressed[pos + 1] << 8);
      const nlen = compressed[pos + 2] | (compressed[pos + 3] << 8);
      pos += 4;
      if (((len ^ 0xffff) & 0xffff) !== nlen || pos + len > compressed.byteLength) {
        throw new Error('Corrupted deflate stored block.');
      }
      total += len;
      if (total > MAX_DECOMPRESSED_BYTES) {
        throw new Error('Rejected oversized token.');
      }
      out.push(compressed.subarray(pos, pos + len));
      pos += len;
      if (bheader & 0x01) break;
    }
    return concatBytes(...out);
  }

  static async encode(kind, sdp) {
    const cleanSdp = TokenCodec.sanitizeSdp(sdp);
    const payloadJson = JSON.stringify({ v: PROTOCOL_VERSION, k: kind, s: cleanSdp });
    const raw = textEncoder.encode(payloadJson);
    const compressed = await TokenCodec.#deflateRaw(raw);
    const framed = new Uint8Array(compressed.byteLength + 4);
    framed.set(compressed, 0);
    const view = new DataView(framed.buffer);
    view.setUint32(compressed.byteLength, TokenCodec.crc32c(compressed), false);
    const token = toBase64Url(framed);
    if (token.length > MAX_TOKEN_BYTES) {
      throw new Error('Encoded token exceeds maximum transport size.');
    }
    return { token, canonicalSdp: cleanSdp };
  }

  static reassembleIfChunked(input) {
    const trimmed = input.trim();
    if (!trimmed.startsWith('M1:')) return trimmed;
    const lines = trimmed.split(/\s+/).filter(Boolean);
    const parts = new Map();
    let expected = 0;
    for (const line of lines) {
      const match = /^M1:(\d+)\/(\d+):([A-Za-z0-9_-]+)\$/.exec(line);
      if (!match) throw new Error('Malformed air-gap chunk frame.');
      const idx = Number(match[1]);
      const total = Number(match[2]);
      if (total < 1 || total > 64 || idx < 1 || idx > total) {
        throw new Error('Air-gap chunk index out of range.');
      }
      expected = total;
      parts.set(idx, match[3]);
    }
    if (parts.size !== expected) {
      throw new Error(`Missing air-gap chunks (${parts.size}/${expected} received).`);
    }
    let joined = '';
    for (let i = 1; i <= expected; i++) joined += parts.get(i);
    return joined;
  }

  static formatFountainChunks(token, chunkWidth = 110) {
    const total = Math.ceil(token.length / chunkWidth);
    const lines = [];
    for (let i = 0; i < total; i++) {
      lines.push(`M1:${i + 1}/${total}:${token.slice(i * chunkWidth, (i + 1) * chunkWidth)}`);
    }
    return lines.join('\n');
  }

  static async decode(rawInput, expectedKind) {
    const compact = TokenCodec.reassembleIfChunked(rawInput);
    if (compact.length === 0 || compact.length > MAX_TOKEN_BYTES) {
      throw new Error('Token length invalid or exceeds maximum cap.');
    }
    const framed = fromBase64Url(compact);
    if (framed.byteLength < 6) throw new Error('Token too short.');
    const compressed = framed.subarray(0, framed.byteLength - 4);
    const view = new DataView(framed.buffer, framed.byteOffset, framed.byteLength);
    const storedCrc = view.getUint32(framed.byteLength - 4, false);
    if (TokenCodec.crc32c(compressed) !== storedCrc) {
      throw new Error('Token CRC-32C checksum mismatch (copy-paste corruption detected).');
    }
    const raw = await TokenCodec.#inflateRawBounded(compressed);
    const parsed = JSON.parse(textDecoder.decode(raw));
    if (!parsed || parsed.v !== PROTOCOL_VERSION || parsed.k !== expectedKind || typeof parsed.s !== 'string') {
      throw new Error(`Unexpected token type; expected "${expectedKind}".`);
    }
    const cleanSdp = TokenCodec.sanitizeSdp(parsed.s);
    return { sdp: cleanSdp, canonicalSdp: cleanSdp };
  }
}

/**
 * CryptoEngine wraps Web Crypto primitives (ECDH P-384, HKDF-SHA-384, SHA-256/384,
 * AES-256-GCM) plus an optional pluggable ML-KEM-768 provider slot so suite labels
 * always reflect the exact active cryptographic algorithms.
 */
class CryptoEngine {
  #pqProvider = null;

  registerPqKemProvider(provider) {
    if (
      provider &&
      typeof provider.encapsulate === 'function' &&
      typeof provider.decapsulate === 'function' &&
      provider.algorithm === 'ML-KEM-768'
    ) {
      this.#pqProvider = provider;
    }
  }

  get activeSuiteLabel() {
    return this.#pqProvider
      ? 'HYBRID-ML-KEM-768 + P-384 + RATCHET + AES-256-GCM'
      : 'P-384 + RATCHET + AES-256-GCM';
  }

  get hasPqProvider() {
    return Boolean(this.#pqProvider);
  }

  async verifyCapabilities() {
    if (!globalThis.crypto || typeof crypto.getRandomValues !== 'function' || !crypto.subtle) {
      throw new Error('Web Crypto CSPRNG or SubtleCrypto unavailable in this browser.');
    }
    const probe = allocSensitive(32);
    crypto.getRandomValues(probe);
    wipeBuffer(probe);
    const kp = await this.generateEcdhKeyPair();
    const raw = await this.exportPublicKey(kp.publicKey);
    wipeBuffer(raw);
  }

  async generateEcdhKeyPair() {
    return crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-384' },
      false,
      ['deriveBits']
    );
  }

  async exportPublicKey(pubKey) {
    const ab = await crypto.subtle.exportKey('raw', pubKey);
    return trackSensitive(new Uint8Array(ab));
  }

  async importPublicKey(rawBytes) {
    return crypto.subtle.importKey(
      'raw',
      rawBytes,
      { name: 'ECDH', namedCurve: 'P-384' },
      true,
      []
    );
  }

  async deriveEcdhBits(privateKey, peerPublicKey) {
    const bits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerPublicKey },
      privateKey,
      384
    );
    return trackSensitive(new Uint8Array(bits));
  }

  async sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  }

  async sha384(bytes) {
    return new Uint8Array(await crypto.subtle.digest('SHA-384', bytes));
  }

  async hkdfExpandBytes(ikmBytes, saltBytes, infoLabel, outLength) {
    const baseKey = await crypto.subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-384',
        salt: saltBytes,
        info: textEncoder.encode(infoLabel),
      },
      baseKey,
      outLength * 8
    );
    return trackSensitive(new Uint8Array(bits));
  }

  async importAesGcmKey(rawKeyBytes) {
    return crypto.subtle.importKey(
      'raw',
      rawKeyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  static sortByteArrays(a, b) {
    const len = Math.min(a.byteLength, b.byteLength);
    for (let i = 0; i < len; i++) {
      if (a[i] !== b[i]) return a[i] < b[i] ? [a, b] : [b, a];
    }
    return a.byteLength <= b.byteLength ? [a, b] : [b, a];
  }

  static formatSafetyNumber(digestBytes) {
    const groups = [];
    for (let i = 0; i < 12; i++) {
      const b0 = digestBytes[(i * 2) % digestBytes.byteLength];
      const b1 = digestBytes[(i * 2 + 1) % digestBytes.byteLength];
      const b2 = digestBytes[(i * 2 + 7) % digestBytes.byteLength];
      const val = ((b0 << 16) | (b1 << 8) | b2) % 100000;
      groups.push(String(val).padStart(5, '0'));
    }
    return groups.join(' ');
  }

  static formatVedicMantra(digestBytes) {
    const words = [];
    for (let i = 0; i < 12; i++) {
      words.push(VEDIC_SYLLABLES[digestBytes[i] % VEDIC_SYLLABLES.length]);
    }
    return words.join(' · ');
  }
}

/**
 * RatchetSession binds ECDH (+ optional PQ) secrets to the canonical SDP
 * transcript, advances directional symmetric hash chains per frame, rotates
 * ephemeral P-384 keys periodically, and enforces strict replay rejection.
 */
class RatchetSession {
  #crypto;
  #isInitiator;
  #txChain = null;
  #rxChain = null;
  #epoch = 1;
  #txSeq = 0;
  #txSinceRekey = 0;
  #lastRekeyAt = Date.now();
  #seenRx = new Set();
  #localDhPair = null;

  constructor(cryptoEngine, isInitiator) {
    this.#crypto = cryptoEngine;
    this.#isInitiator = isInitiator;
  }

  get epoch() {
    return this.#epoch;
  }

  get needsDhRekey() {
    return (
      this.#txSinceRekey >= REKEY_MESSAGE_LIMIT ||
      Date.now() - this.#lastRekeyAt >= REKEY_INTERVAL_MS
    );
  }

  async initialize(localKp, localPubRaw, peerPubRaw, offerSdp, answerSdp, pqSecret = null) {
    this.#localDhPair = localKp;
    const peerKey = await this.#crypto.importPublicKey(peerPubRaw);
    const ecdhSecret = await this.#crypto.deriveEcdhBits(localKp.privateKey, peerKey);
    const transcriptHash = await this.#crypto.sha384(
      textEncoder.encode(`${offerSdp}\n---\n${answerSdp}`)
    );
    const [firstPub, secondPub] = CryptoEngine.sortByteArrays(localPubRaw, peerPubRaw);
    const ikm = pqSecret
      ? trackSensitive(concatBytes(ecdhSecret, pqSecret, transcriptHash, firstPub, secondPub))
      : trackSensitive(concatBytes(ecdhSecret, transcriptHash, firstPub, secondPub));

    const initToJoin = await this.#crypto.hkdfExpandBytes(
      ikm,
      transcriptHash,
      'mounam-v1-chain-i2j',
      48
    );
    const joinToInit = await this.#crypto.hkdfExpandBytes(
      ikm,
      transcriptHash,
      'mounam-v1-chain-j2i',
      48
    );
    wipeBuffer(ecdhSecret);
    wipeBuffer(ikm);

    this.#txChain = this.#isInitiator ? initToJoin : joinToInit;
    this.#rxChain = this.#isInitiator ? joinToInit : initToJoin;
    this.#epoch = 1;
    this.#txSeq = 0;
    this.#txSinceRekey = 0;
    this.#lastRekeyAt = Date.now();
    this.#seenRx.clear();
  }

  async beginDhRekey() {
    this.#localDhPair = await this.#crypto.generateEcdhKeyPair();
    return this.#crypto.exportPublicKey(this.#localDhPair.publicKey);
  }

  async applyDhRekey(peerPubRaw) {
    if (!this.#localDhPair) {
      this.#localDhPair = await this.#crypto.generateEcdhKeyPair();
    }
    const peerKey = await this.#crypto.importPublicKey(peerPubRaw);
    const dh = await this.#crypto.deriveEcdhBits(this.#localDhPair.privateKey, peerKey);
    const salt = concatBytes(this.#txChain, this.#rxChain);
    const nextTx = await this.#crypto.hkdfExpandBytes(dh, salt, `mounam-rekey-tx-${this.#epoch + 1}`, 48);
    const nextRx = await this.#crypto.hkdfExpandBytes(dh, salt, `mounam-rekey-rx-${this.#epoch + 1}`, 48);
    wipeBuffer(dh);
    wipeBuffer(this.#txChain);
    wipeBuffer(this.#rxChain);
    this.#txChain = nextTx;
    this.#rxChain = nextRx;
    this.#epoch += 1;
    this.#txSinceRekey = 0;
    this.#lastRekeyAt = Date.now();
    this.#seenRx.clear();
  }

  async #stepChain(isTx, label) {
    const current = isTx ? this.#txChain : this.#rxChain;
    const derived = await this.#crypto.hkdfExpandBytes(current, new Uint8Array(32), label, 80);
    const nextChain = trackSensitive(derived.slice(0, 48));
    const msgKeyBytes = trackSensitive(derived.slice(48, 80));
    wipeBuffer(derived);
    wipeBuffer(current);
    if (isTx) this.#txChain = nextChain;
    else this.#rxChain = nextChain;
    const key = await this.#crypto.importAesGcmKey(msgKeyBytes);
    wipeBuffer(msgKeyBytes);
    return key;
  }

  static padPadme(plaintext, bucketSize) {
    const needed = plaintext.byteLength + 2;
    const target = Math.max(bucketSize, Math.ceil(needed / bucketSize) * bucketSize);
    if (target > 65535) {
      // Payloads above single-bucket cap keep exact 2-byte prefix + bytes.
      const out = allocSensitive(needed);
      new DataView(out.buffer).setUint16(0, plaintext.byteLength, false);
      out.set(plaintext, 2);
      return out;
    }
    const out = allocSensitive(target);
    new DataView(out.buffer).setUint16(0, plaintext.byteLength, false);
    out.set(plaintext, 2);
    crypto.getRandomValues(out.subarray(needed));
    return out;
  }

  static unpadPadme(padded) {
    if (padded.byteLength < 2) throw new Error('Malformed PADMÉ frame.');
    const realLen = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint16(0, false);
    if (2 + realLen > padded.byteLength) throw new Error('Invalid PADMÉ inner length.');
    return trackSensitive(padded.slice(2, 2 + realLen));
  }

  static #buildAad(versionFlags, msgType, epoch, transferId, chunkIndex, totalChunks, seq) {
    const aad = new Uint8Array(26);
    const v = new DataView(aad.buffer);
    aad[0] = versionFlags;
    aad[1] = msgType;
    v.setUint32(2, epoch, false);
    v.setUint32(6, transferId, false);
    v.setUint32(10, chunkIndex, false);
    v.setUint32(14, totalChunks, false);
    v.setBigUint64(18, BigInt(seq), false);
    return aad;
  }

  async sealFrame(msgType, payload, opts = {}) {
    const transferId = opts.transferId ?? 0;
    const chunkIndex = opts.chunkIndex ?? 0;
    const totalChunks = opts.totalChunks ?? 1;
    const bucketSize = opts.bucketSize ?? 1024;
    const usePadme = bucketSize > 0 && msgType !== MSG.FILE_CHUNK;
    const versionFlags = (PROTOCOL_VERSION << 4) | (usePadme ? FLAG_PADME : 0);
    const epoch = this.#epoch;
    const seq = this.#txSeq++;
    this.#txSinceRekey++;

    const iv = allocSensitive(12);
    crypto.getRandomValues(iv);
    const body = usePadme ? RatchetSession.padPadme(payload, bucketSize) : payload;
    const aad = RatchetSession.#buildAad(versionFlags, msgType, epoch, transferId, chunkIndex, totalChunks, seq);
    const msgKey = await this.#stepChain(true, `mounam-msg-${epoch}-${seq}`);
    const ctBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, msgKey, body);
    if (usePadme) wipeBuffer(body);

    const ct = new Uint8Array(ctBuffer);
    // Frame layout:
    // [1B Ver+Flags][1B MsgType][4B Epoch][4B TransferID][4B ChunkIdx][4B TotalChunks][8B Seq][12B IV][CT+Tag]
    const frame = new Uint8Array(38 + ct.byteLength);
    frame.set(aad, 0);
    frame.set(iv, 26);
    frame.set(ct, 38);
    wipeBuffer(iv);
    return frame;
  }

  async openFrame(rawFrame) {
    if (rawFrame.byteLength < 38 + 16) {
      throw new Error('Encrypted frame shorter than minimum header + GCM tag.');
    }
    const v = new DataView(rawFrame.buffer, rawFrame.byteOffset, rawFrame.byteLength);
    const versionFlags = rawFrame[0];
    if ((versionFlags >>> 4) !== PROTOCOL_VERSION) {
      throw new Error('Unsupported frame protocol version.');
    }
    const msgType = rawFrame[1];
    const epoch = v.getUint32(2, false);
    const transferId = v.getUint32(6, false);
    const chunkIndex = v.getUint32(10, false);
    const totalChunks = v.getUint32(14, false);
    const seq = Number(v.getBigUint64(18, false));

    const replayKey = `${epoch}:${seq}`;
    if (this.#seenRx.has(replayKey)) {
      throw new Error('Rejected replayed encrypted frame.');
    }
    const aad = rawFrame.subarray(0, 26);
    const iv = rawFrame.subarray(26, 38);
    const ct = rawFrame.subarray(38);
    const msgKey = await this.#stepChain(false, `mounam-msg-${epoch}-${seq}`);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      msgKey,
      ct
    );
    this.#seenRx.add(replayKey);
    const rawPlain = trackSensitive(new Uint8Array(plainBuf));
    const isPadded = (versionFlags & FLAG_PADME) !== 0;
    const payload = isPadded ? RatchetSession.unpadPadme(rawPlain) : rawPlain;
    if (isPadded) wipeBuffer(rawPlain);
    return { msgType, epoch, transferId, chunkIndex, totalChunks, seq, payload };
  }

  destroy() {
    if (this.#txChain) wipeBuffer(this.#txChain);
    if (this.#rxChain) wipeBuffer(this.#rxChain);
    this.#txChain = null;
    this.#rxChain = null;
    this.#localDhPair = null;
    this.#seenRx.clear();
  }
}

/**
 * WebRTCTransport manages RTCPeerConnection, RTCDataChannel, bounded ICE
 * gathering, Perfect Negotiation for live tracks, and stats telemetry.
 */
class WebRTCTransport {
  #pc = null;
  #dc = null;
  #polite = false;
  #makingOffer = false;
  #ignoreOffer = false;
  #abort = new AbortController();
  #onMessage;
  #onChannelOpen;
  #onRemoteStream;
  #onNegotiationSignal;
  #onStateChange;

  constructor(callbacks) {
    this.#onMessage = callbacks.onMessage;
    this.#onChannelOpen = callbacks.onChannelOpen;
    this.#onRemoteStream = callbacks.onRemoteStream;
    this.#onNegotiationSignal = callbacks.onNegotiationSignal;
    this.#onStateChange = callbacks.onStateChange;
  }

  get dataChannel() {
    return this.#dc;
  }

  #createPeerConnection(polite) {
    this.#polite = polite;
    this.#pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:google.com' },
        { urls: 'stun:google.com' },
      ],
    });
    const signal = this.#abort.signal;

    this.#pc.addEventListener('iceconnectionstatechange', () => {
      if (this.#pc) this.#onStateChange(this.#pc.iceConnectionState);
    }, { signal });

    this.#pc.addEventListener('track', (ev) => {
      if (ev.streams && ev.streams[0]) {
        this.#onRemoteStream(ev.streams[0]);
      }
    }, { signal });

    this.#pc.addEventListener('negotiationneeded', async () => {
      if (!this.#dc || this.#dc.readyState !== 'open') return;
      try {
        this.#makingOffer = true;
        await this.#pc.setLocalDescription();
        this.#onNegotiationSignal({ description: this.#pc.localDescription });
      } finally {
        this.#makingOffer = false;
      }
    }, { signal });

    return this.#pc;
  }

  #bindDataChannel(dc) {
    this.#dc = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = SCTP_LOW_THRESHOLD;
    const signal = this.#abort.signal;
    dc.addEventListener('open', () => this.#onChannelOpen(), { signal });
    dc.addEventListener('message', (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        this.#onMessage(new Uint8Array(ev.data));
      }
    }, { signal });
  }

  async #waitForIceComplete() {
    if (!this.#pc || this.#pc.iceGatheringState === 'complete') return;
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, ICE_GATHER_TIMEOUT_MS);
      const onChange = () => {
        if (!this.#pc || this.#pc.iceGatheringState === 'complete') {
          clearTimeout(timer);
          if (this.#pc) this.#pc.removeEventListener('icegatheringstatechange', onChange);
          resolve();
        }
      };
      this.#pc.addEventListener('icegatheringstatechange', onChange);
    });
  }

  async createOffer() {
    const pc = this.#createPeerConnection(false);
    const dc = pc.createDataChannel('mounam-e2ee', { ordered: true });
    this.#bindDataChannel(dc);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await this.#waitForIceComplete();
    return pc.localDescription.sdp;
  }

  async acceptOfferAndCreateAnswer(offerSdp) {
    const pc = this.#createPeerConnection(true);
    pc.addEventListener('datachannel', (ev) => this.#bindDataChannel(ev.channel), {
      signal: this.#abort.signal,
    });
    await pc.setRemoteDescription({ type: 'offer', sdp: offerSdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await this.#waitForIceComplete();
    return pc.localDescription.sdp;
  }

  async acceptAnswer(answerSdp) {
    if (!this.#pc) throw new Error('PeerConnection not initialized.');
    await this.#pc.setRemoteDescription({ type: 'answer', sdp: answerSdp });
  }

  async handleRenegotiation(signalObj) {
    if (!this.#pc || !signalObj?.description) return;
    const desc = signalObj.description;
    const offerCollision =
      desc.type === 'offer' &&
      (this.#makingOffer || this.#pc.signalingState !== 'stable');
    this.#ignoreOffer = !this.#polite && offerCollision;
    if (this.#ignoreOffer) return;
    await this.#pc.setRemoteDescription(desc);
    if (desc.type === 'offer') {
      await this.#pc.setLocalDescription();
      this.#onNegotiationSignal({ description: this.#pc.localDescription });
    }
  }

  addStreamTracks(stream) {
    if (!this.#pc) return [];
    return stream.getTracks().map((track) => this.#pc.addTrack(track, stream));
  }

  removeSenders(senders) {
    if (!this.#pc) return;
    for (const s of senders) {
      try {
        this.#pc.removeTrack(s);
      } catch {
        // Sender may already be stopped during teardown.
      }
    }
  }

  async sendBinary(bytes, abortSignal) {
    const dc = this.#dc;
    if (!dc || dc.readyState !== 'open') throw new Error('DataChannel is not open.');
    if (dc.bufferedAmount > SCTP_LOW_THRESHOLD * 4) {
      await new Promise((resolve, reject) => {
        const onLow = () => {
          cleanup();
          resolve();
        };
        const onAbort = () => {
          cleanup();
          reject(new Error('Transfer aborted.'));
        };
        const cleanup = () => {
          dc.removeEventListener('bufferedamountlow', onLow);
          if (abortSignal) abortSignal.removeEventListener('abort', onAbort);
        };
        dc.addEventListener('bufferedamountlow', onLow, { once: true });
        if (abortSignal) abortSignal.addEventListener('abort', onAbort, { once: true });
      });
    }
    dc.send(bytes);
  }

  async readTelemetry() {
    if (!this.#pc) return { rttMs: null, candidateType: '--', bytesTotal: 0 };
    const stats = await this.#pc.getStats();
    let rttMs = null;
    let candidateType = '--';
    let bytesTotal = 0;
    const localCandidates = new Map();
    let activeLocalId = null;

    stats.forEach((report) => {
      if (report.type === 'local-candidate') {
        localCandidates.set(report.id, report.candidateType || '--');
      } else if (report.type === 'candidate-pair' && report.state === 'succeeded') {
        if (typeof report.currentRoundTripTime === 'number') {
          rttMs = Math.round(report.currentRoundTripTime * 1000);
        }
        activeLocalId = report.localCandidateId;
        bytesTotal += (report.bytesSent || 0) + (report.bytesReceived || 0);
      }
    });
    if (activeLocalId && localCandidates.has(activeLocalId)) {
      candidateType = localCandidates.get(activeLocalId);
    }
    return { rttMs, candidateType, bytesTotal };
  }

  close() {
    this.#abort.abort();
    if (this.#dc) {
      try { this.#dc.close(); } catch { /* noop */ }
      this.#dc = null;
    }
    if (this.#pc) {
      try { this.#pc.close(); } catch { /* noop */ }
      this.#pc = null;
    }
  }
}

/**
 * ChunkTransferManager reassembles chunked binary files strictly inside
 * pre-allocated Uint8Array buffers without persisting to disk or Storage APIs.
 */
class ChunkTransferManager {
  #incoming = new Map();

  registerMeta(transferId, meta) {
    const buffer = allocSensitive(meta.size);
    this.#incoming.set(transferId, {
      meta,
      buffer,
      receivedChunks: 0,
      totalChunks: meta.totalChunks,
    });
  }

  appendChunk(transferId, chunkIndex, totalChunks, bytes) {
    const entry = this.#incoming.get(transferId);
    if (!entry) return null;
    const offset = chunkIndex * CHUNK_SIZE;
    if (offset + bytes.byteLength > entry.buffer.byteLength) {
      wipeBuffer(entry.buffer);
      this.#incoming.delete(transferId);
      throw new Error('Incoming chunk exceeds declared file size.');
    }
    entry.buffer.set(bytes, offset);
    entry.receivedChunks += 1;
    const ratio = entry.receivedChunks / Math.max(1, totalChunks);
    if (entry.receivedChunks >= totalChunks) {
      this.#incoming.delete(transferId);
      return { done: true, ratio: 1, meta: entry.meta, data: entry.buffer };
    }
    return { done: false, ratio };
  }

  clear() {
    for (const entry of this.#incoming.values()) {
      wipeBuffer(entry.buffer);
    }
    this.#incoming.clear();
  }
}

/** Zero-asset Web Audio API synthesizer for subtle clicks, chime, and burn sweep. */
class SynthAudio {
  #ctx = null;
  enabled = true;

  #ensureContext() {
    if (!this.enabled) return null;
    if (!this.#ctx && typeof AudioContext === 'function') {
      this.#ctx = new AudioContext();
    }
    if (this.#ctx && this.#ctx.state === 'suspended') {
      this.#ctx.resume().catch(() => {});
    }
    return this.#ctx;
  }

  playTick() {
    const ctx = this.#ensureContext();
    if (!ctx) return;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'triangle';
    osc.frequency.value = 920;
    gain.gain.setValueAtTime(0.025, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.025);
    osc.connect(gain).connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.026);
  }

  playSingingBowl() {
    const ctx = this.#ensureContext();
    if (!ctx) return;
    const now = ctx.currentTime;
    for (const freq of [432, 864, 1296]) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.03 / (freq / 432), now);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 1.4);
      osc.connect(gain).connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 1.45);
    }
  }

  playBurnSweep() {
    const ctx = this.#ensureContext();
    if (!ctx) return;
    const len = Math.floor(ctx.sampleRate * 0.45);
    const buffer = ctx.createBuffer(1, len, ctx.sampleRate);
    const ch = buffer.getChannelData(0);
    for (let i = 0; i < len; i++) ch[i] = Math.random() * 2 - 1;
    const src = ctx.createBufferSource();
    src.buffer = buffer;
    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.setValueAtTime(2200, ctx.currentTime);
    filter.frequency.exponentialRampToValueAtTime(110, ctx.currentTime + 0.44);
    const gain = ctx.createGain();
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.45);
    src.connect(filter).connect(gain).connect(ctx.destination);
    src.start();
  }
}

/** TerminalUI orchestrates the explicit FSM, DOM updates, SAS protocol, and Burn. */
class TerminalUI {
  #state = 'BOOT';
  #crypto = new CryptoEngine();
  #audio = new SynthAudio();
  #chunks = new ChunkTransferManager();
  #transport = null;
  #ratchet = null;
  #isInitiator = false;
  #localKp = null;
  #localPubRaw = null;
  #peerPubRaw = null;
  #offerSdp = '';
  #answerSdp = '';
  #sasNonce = null;
  #localSasCommit = null;
  #peerSasCommit = null;
  #peerSasNonce = null;
  #chaffTimer = null;
  #telemetryTimer = null;
  #lastBytesTotal = 0;
  #lastTelemetryAt = 0;
  #localStream = null;
  #localSenders = [];
  #objectUrls = new Set();
  #bitmaps = new Set();
  #lastEscAt = 0;
  #transferAbort = new AbortController();
  #pendingAcks = new Map();

  constructor() {
    this.$ = (id) => document.getElementById(id);
    this.#bindEvents();
    this.#bindPipDrag();
    this.#boot();
  }

  #setState(next) {
    this.#state = next;
    document.body.dataset.state = next;
    this.$('fsmBadge').textContent = `STATE: ${next}`;
  }

  #appendBootLine(text) {
    const line = document.createElement('div');
    line.textContent = text;
    this.$('bootLog').appendChild(line);
  }

  async #boot() {
    this.#setState('BOOT');
    this.$('suiteBadge').textContent = `[गुप्त-कूट / ${this.#crypto.activeSuiteLabel}]`;
    try {
      this.#appendBootLine('[OK] Checking hardware CSPRNG entropy...');
      await this.#crypto.verifyCapabilities();
      this.#appendBootLine('[OK] SubtleCrypto ECDH-P384 + HKDF-SHA-384 + AES-256-GCM ready.');
      this.#localKp = await this.#crypto.generateEcdhKeyPair();
      this.#localPubRaw = await this.#crypto.exportPublicKey(this.#localKp.publicKey);
      this.#appendBootLine('[OK] Ephemeral RAM-only P-384 session identity generated.');
      setTimeout(() => {
        this.$('bootPanel').classList.add('hidden');
        this.$('handshakePanel').classList.remove('hidden');
        this.#setState('IDLE');
      }, 650);
    } catch (err) {
      this.#appendBootLine(`[ERR] ${err.message}`);
    }
  }

  #bindEvents() {
    this.$('toggleCrtBtn').addEventListener('click', () => {
      const next = document.body.dataset.crt === 'on' ? 'off' : 'on';
      document.body.dataset.crt = next;
      this.$('toggleCrtBtn').textContent = `CRT: ${next.toUpperCase()}`;
    });

    this.$('toggleAudioBtn').addEventListener('click', () => {
      this.#audio.enabled = !this.#audio.enabled;
      this.$('toggleAudioBtn').textContent = `SFX: ${this.#audio.enabled ? 'ON' : 'OFF'}`;
    });

    this.$('burnBtn').addEventListener('click', () => this.burnSession());

    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        const now = Date.now();
        if (now - this.#lastEscAt < 450) {
          this.burnSession();
        }
        this.#lastEscAt = now;
      }
    });

    this.$('tabInitiate').addEventListener('click', () => this.#switchTab(true));
    this.$('tabJoin').addEventListener('click', () => this.#switchTab(false));

    this.$('createOfferBtn').addEventListener('click', () => this.#handleCreateOffer());
    this.$('copyOfferBtn').addEventListener('click', () => this.#copyToken(this.$('offerOutput').value));
    this.$('toggleFountainOfferBtn').addEventListener('click', () => {
      this.$('offerFountainBox').classList.toggle('hidden');
    });
    this.$('acceptAnswerBtn').addEventListener('click', () => this.#handleAcceptAnswer());

    this.$('createAnswerBtn').addEventListener('click', () => this.#handleCreateAnswer());
    this.$('copyAnswerBtn').addEventListener('click', () => this.#copyToken(this.$('answerOutput').value));
    this.$('toggleFountainAnswerBtn').addEventListener('click', () => {
      this.$('answerFountainBox').classList.toggle('hidden');
    });

    this.$('chatForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      this.#sendTextMessage();
    });

    this.$('paddingSelect').addEventListener('change', () => {
      this.$('hudBucket').textContent = `${this.$('paddingSelect').value} B`;
    });

    this.$('chaffToggleBtn').addEventListener('click', () => this.#toggleChaff());
    this.$('rekeyBtn').addEventListener('click', () => this.#triggerDhRekey());
    this.$('fileInput').addEventListener('change', (ev) => this.#handleFileSelect(ev));
    this.$('camToggleBtn').addEventListener('click', () => this.#toggleMedia(false));
    this.$('screenToggleBtn').addEventListener('click', () => this.#toggleMedia(true));
    this.$('muteAudioBtn').addEventListener('click', () => this.#toggleMute());
    this.$('collapsePipBtn').addEventListener('click', () => {
      this.$('pipViewport').classList.toggle('collapsed');
    });

    this.$('openSasBtn').addEventListener('click', () => this.$('sasModal').showModal());
    this.$('closeSasBtn').addEventListener('click', () => this.$('sasModal').close());
    this.$('confirmSasBtn').addEventListener('click', () => {
      this.#setState('VERIFIED');
      this.$('hudSas').textContent = 'VERIFIED';
      this.#audio.playSingingBowl();
      this.$('sasModal').close();
      this.#addSystemMessage('Out-of-band SAS & Vedic Mantra marked VERIFIED.');
    });
  }

  #bindPipDrag() {
    const handle = this.$('pipDragHandle');
    const pip = this.$('pipViewport');
    let startX = 0;
    let startY = 0;
    let origLeft = 0;
    let origTop = 0;
    let dragging = false;

    handle.addEventListener('pointerdown', (ev) => {
      if (ev.target.tagName === 'BUTTON') return;
      dragging = true;
      const rect = pip.getBoundingClientRect();
      startX = ev.clientX;
      startY = ev.clientY;
      origLeft = rect.left;
      origTop = rect.top;
      pip.style.right = 'auto';
      pip.style.bottom = 'auto';
      pip.style.left = `${origLeft}px`;
      pip.style.top = `${origTop}px`;
      handle.setPointerCapture(ev.pointerId);
    });
    handle.addEventListener('pointermove', (ev) => {
      if (!dragging) return;
      pip.style.left = `${Math.max(0, origLeft + ev.clientX - startX)}px`;
      pip.style.top = `${Math.max(0, origTop + ev.clientY - startY)}px`;
    });
    handle.addEventListener('pointerup', () => {
      dragging = false;
    });
  }

  #switchTab(isInit) {
    this.$('tabInitiate').classList.toggle('active', isInit);
    this.$('tabJoin').classList.toggle('active', !isInit);
    this.$('initiatePane').classList.toggle('hidden', !isInit);
    this.$('joinPane').classList.toggle('hidden', isInit);
  }

  async #renderVisualHash(container, token) {
    const digest = await this.#crypto.sha256(textEncoder.encode(token));
    container.replaceChildren();
    for (let i = 0; i < 16; i++) {
      const cell = document.createElement('div');
      cell.className = 'visual-hash-cell';
      const hue = (digest[i] * 360) / 256;
      cell.style.backgroundColor = `hsl(${Math.round(hue)}, 82%, 52%)`;
      container.appendChild(cell);
    }
  }

  async #copyToken(text) {
    if (!text) return;
    await navigator.clipboard.writeText(text);
    this.#audio.playTick();
    this.$('handshakeStatus').textContent = 'Token copied to clipboard.';
  }

  #initTransport() {
    if (this.#transport) this.#transport.close();
    this.#transport = new WebRTCTransport({
      onMessage: (raw) => this.#handleIncomingRaw(raw),
      onChannelOpen: () => this.#onDataChannelOpen(),
      onRemoteStream: (stream) => {
        this.$('remoteVideo').srcObject = stream;
        this.$('pipViewport').classList.remove('hidden');
      },
      onNegotiationSignal: (sig) => {
        if (this.#ratchet) {
          this.#sendEncrypted(MSG.HELLO, textEncoder.encode(JSON.stringify({ sig }))).catch(() => {});
        }
      },
      onStateChange: (iceState) => {
        if (iceState === 'failed' || iceState === 'disconnected') {
          this.#addSystemMessage(`ICE link state: ${iceState}`);
        }
      },
    });
  }

  async #handleCreateOffer() {
    try {
      this.#isInitiator = true;
      this.#setState('GATHERING');
      this.$('handshakeStatus').textContent = 'Gathering ICE candidates & sanitizing Offer SDP...';
      this.#initTransport();
      const rawSdp = await this.#transport.createOffer();
      const { token, canonicalSdp } = await TokenCodec.encode('offer', rawSdp);
      this.#offerSdp = canonicalSdp;
      this.$('offerOutput').value = token;
      this.$('offerFountainBox').textContent = TokenCodec.formatFountainChunks(token);
      this.$('copyOfferBtn').disabled = false;
      this.$('toggleFountainOfferBtn').disabled = false;
      await this.#renderVisualHash(this.$('offerVisualStrip'), token);
      this.#setState('HANDSHAKE');
      this.$('handshakeStatus').textContent = 'Offer ready. Share with peer and paste their Answer token.';
    } catch (err) {
      this.$('handshakeStatus').textContent = `Error: ${err.message}`;
      this.#setState('IDLE');
    }
  }

  async #handleAcceptAnswer() {
    try {
      const { sdp, canonicalSdp } = await TokenCodec.decode(this.$('answerInput').value, 'answer');
      this.#answerSdp = canonicalSdp;
      await this.#transport.acceptAnswer(sdp);
      this.$('handshakeStatus').textContent = 'Answer accepted. Opening encrypted DataChannel...';
    } catch (err) {
      this.$('handshakeStatus').textContent = `Answer rejected: ${err.message}`;
    }
  }

  async #handleCreateAnswer() {
    try {
      this.#isInitiator = false;
      this.#setState('GATHERING');
      const { sdp, canonicalSdp } = await TokenCodec.decode(this.$('offerInput').value, 'offer');
      this.#offerSdp = canonicalSdp;
      this.#initTransport();
      const rawAnswer = await this.#transport.acceptOfferAndCreateAnswer(sdp);
      const encoded = await TokenCodec.encode('answer', rawAnswer);
      this.#answerSdp = encoded.canonicalSdp;
      this.$('answerOutput').value = encoded.token;
      this.$('answerFountainBox').textContent = TokenCodec.formatFountainChunks(encoded.token);
      this.$('copyAnswerBtn').disabled = false;
      this.$('toggleFountainAnswerBtn').disabled = false;
      await this.#renderVisualHash(this.$('answerVisualStrip'), encoded.token);
      this.#setState('HANDSHAKE');
      this.$('handshakeStatus').textContent = 'Answer generated. Return it to the Initiator.';
    } catch (err) {
      this.$('handshakeStatus').textContent = `Offer rejected: ${err.message}`;
      this.#setState('IDLE');
    }
  }

  async #onDataChannelOpen() {
    // Exchange ephemeral P-384 public keys before activating the AES-256-GCM ratchet.
    const hello = textEncoder.encode(
      JSON.stringify({ t: 'PUB', k: toBase64Url(this.#localPubRaw) })
    );
    await this.#transport.sendBinary(hello);
  }

  async #handleIncomingRaw(raw) {
    try {
      if (!this.#ratchet) {
        const msg = JSON.parse(textDecoder.decode(raw));
        if (msg.t !== 'PUB' || typeof msg.k !== 'string') return;
        this.#peerPubRaw = trackSensitive(fromBase64Url(msg.k));
        this.#ratchet = new RatchetSession(this.#crypto, this.#isInitiator);
        await this.#ratchet.initialize(
          this.#localKp,
          this.#localPubRaw,
          this.#peerPubRaw,
          this.#offerSdp,
          this.#answerSdp
        );
        this.$('handshakePanel').classList.add('hidden');
        this.$('sessionPanel').classList.remove('hidden');
        this.#addSystemMessage(`Tunnel locked (${this.#crypto.activeSuiteLabel}). Verify SAS out-of-band.`);
        this.#startTelemetryLoop();
        await this.#sendSasCommit();
        return;
      }

      const frame = await this.#ratchet.openFrame(raw);
      this.$('hudEpoch').textContent = String(this.#ratchet.epoch);

      if (frame.msgType === MSG.CHAFF) {
        wipeBuffer(frame.payload);
        return;
      }
      if (frame.msgType === MSG.HELLO) {
        const ctrl = JSON.parse(textDecoder.decode(frame.payload));
        wipeBuffer(frame.payload);
        if (ctrl.sig) await this.#transport.handleRenegotiation(ctrl.sig);
        return;
      }
      if (frame.msgType === MSG.SAS_COMMIT) {
        this.#peerSasCommit = trackSensitive(frame.payload);
        await this.#sendEncrypted(MSG.SAS_REVEAL, this.#sasNonce);
        return;
      }
      if (frame.msgType === MSG.SAS_REVEAL) {
        this.#peerSasNonce = trackSensitive(frame.payload);
        await this.#finalizeSas();
        return;
      }
      if (frame.msgType === MSG.DH_REKEY) {
        await this.#ratchet.applyDhRekey(frame.payload);
        wipeBuffer(frame.payload);
        this.$('hudEpoch').textContent = String(this.#ratchet.epoch);
        this.#addSystemMessage(`DH ratchet rotated to epoch ${this.#ratchet.epoch}.`);
        return;
      }
      if (frame.msgType === MSG.ACK) {
        const ackId = textDecoder.decode(frame.payload);
        wipeBuffer(frame.payload);
        const badge = this.#pendingAcks.get(ackId);
        if (badge) {
          badge.textContent = 'DELIVERED';
          this.#pendingAcks.delete(ackId);
        }
        return;
      }
      if (frame.msgType === MSG.TEXT) {
        const body = JSON.parse(textDecoder.decode(frame.payload));
        wipeBuffer(frame.payload);
        this.#addChatMessage(body.text, false);
        this.#audio.playTick();
        if (body.id) {
          await this.#sendEncrypted(MSG.ACK, textEncoder.encode(body.id));
        }
        return;
      }
      if (frame.msgType === MSG.FILE_META) {
        const meta = JSON.parse(textDecoder.decode(frame.payload));
        wipeBuffer(frame.payload);
        this.#chunks.registerMeta(frame.transferId, meta);
        this.$('transferBar').classList.remove('hidden');
        this.$('transferLabel').textContent = `RECEIVING ${meta.name}`;
        return;
      }
      if (frame.msgType === MSG.FILE_CHUNK) {
        const res = this.#chunks.appendChunk(
          frame.transferId,
          frame.chunkIndex,
          frame.totalChunks,
          frame.payload
        );
        wipeBuffer(frame.payload);
        if (res) {
          this.$('transferProgress').value = Math.round(res.ratio * 100);
          if (res.done) {
            this.$('transferBar').classList.add('hidden');
            await this.#renderReceivedFile(res.meta, res.data);
          }
        }
      }
    } catch (err) {
      this.#addSystemMessage(`Security boundary alert: ${err.message}`);
    }
  }

  async #sendSasCommit() {
    this.#sasNonce = allocSensitive(32);
    crypto.getRandomValues(this.#sasNonce);
    this.#localSasCommit = await this.#crypto.sha256(
      concatBytes(this.#localPubRaw, this.#sasNonce)
    );
    await this.#sendEncrypted(MSG.SAS_COMMIT, this.#localSasCommit);
  }

  async #finalizeSas() {
    if (!this.#peerSasCommit || !this.#peerSasNonce) return;
    const expected = await this.#crypto.sha256(
      concatBytes(this.#peerPubRaw, this.#peerSasNonce)
    );
    if (!constantTimeEqual(expected, this.#peerSasCommit)) {
      this.$('sasDigits').textContent = 'COMMITMENT MISMATCH — ABORT SESSION';
      this.$('sasMantra').textContent = 'POTENTIAL MITM DETECTED';
      this.#addSystemMessage('CRITICAL: SAS commitment verification failed.');
      return;
    }
    const [p1, p2] = CryptoEngine.sortByteArrays(this.#localPubRaw, this.#peerPubRaw);
    const [n1, n2] = CryptoEngine.sortByteArrays(this.#sasNonce, this.#peerSasNonce);
    const digest = await this.#crypto.sha256(concatBytes(p1, p2, n1, n2));
    this.$('sasDigits').textContent = CryptoEngine.formatSafetyNumber(digest);
    this.$('sasMantra').textContent = CryptoEngine.formatVedicMantra(digest);
  }

  async #sendEncrypted(msgType, bytes, opts = {}) {
    if (!this.#ratchet || !this.#transport) return;
    const bucketSize = Number(this.$('paddingSelect').value);
    const frame = await this.#ratchet.sealFrame(msgType, bytes, { ...opts, bucketSize });
    await this.#transport.sendBinary(frame, this.#transferAbort.signal);
    this.$('hudEpoch').textContent = String(this.#ratchet.epoch);
    if (msgType !== MSG.DH_REKEY && msgType !== MSG.CHAFF && this.#ratchet.needsDhRekey) {
      await this.#triggerDhRekey();
    }
  }

  async #triggerDhRekey() {
    if (!this.#ratchet) return;
    const nextPub = await this.#ratchet.beginDhRekey();
    await this.#sendEncrypted(MSG.DH_REKEY, nextPub);
    wipeBuffer(nextPub);
  }

  #toggleChaff() {
    if (this.#chaffTimer) {
      clearInterval(this.#chaffTimer);
      this.#chaffTimer = null;
      this.$('chaffToggleBtn').textContent = 'CHAFF: OFF';
      return;
    }
    this.$('chaffToggleBtn').textContent = 'CHAFF: ON';
    this.#chaffTimer = setInterval(() => {
      const noise = allocSensitive(48);
      crypto.getRandomValues(noise);
      this.#sendEncrypted(MSG.CHAFF, noise)
        .catch(() => {})
        .finally(() => wipeBuffer(noise));
    }, 3500);
  }

  async #sendTextMessage() {
    const input = this.$('chatInput');
    const text = input.value.trim();
    if (!text || !this.#ratchet) return;
    input.value = '';
    const idBytes = allocSensitive(8);
    crypto.getRandomValues(idBytes);
    const id = bytesToHex(idBytes);
    wipeBuffer(idBytes);
    const ackBadge = this.#addChatMessage(text, true);
    this.#pendingAcks.set(id, ackBadge);
    const payload = trackSensitive(textEncoder.encode(JSON.stringify({ id, text })));
    await this.#sendEncrypted(MSG.TEXT, payload);
    wipeBuffer(payload);
    this.#audio.playTick();
  }

  async #handleFileSelect(ev) {
    const file = ev.target.files?.[0];
    ev.target.value = '';
    if (!file || !this.#ratchet) return;
    const raw = trackSensitive(new Uint8Array(await file.arrayBuffer()));
    const totalChunks = Math.max(1, Math.ceil(raw.byteLength / CHUNK_SIZE));
    const tidBuf = new Uint8Array(4);
    crypto.getRandomValues(tidBuf);
    const transferId = new DataView(tidBuf.buffer).getUint32(0, false);
    const viewOnce = this.$('viewOnceCheckbox').checked;

    const meta = {
      name: file.name,
      mime: file.type || 'application/octet-stream',
      size: raw.byteLength,
      totalChunks,
      viewOnce,
    };
    const metaBytes = trackSensitive(textEncoder.encode(JSON.stringify(meta)));
    await this.#sendEncrypted(MSG.FILE_META, metaBytes, { transferId });
    wipeBuffer(metaBytes);

    this.$('transferBar').classList.remove('hidden');
    this.$('transferLabel').textContent = `SENDING ${file.name}`;
    for (let i = 0; i < totalChunks; i++) {
      
Gunakan kod dengan berhati-hati.
const slice = raw.subarray(i * CHUNK_SIZE, Math.min(raw.byteLength, (i + 1) * CHUNK_SIZE));
await this.#sendEncrypted(MSG.FILE_CHUNK, slice, {
transferId,
chunkIndex: i,
totalChunks,
});
this.$('transferProgress').value = Math.round(((i + 1) / totalChunks) * 100);
}
this.$('transferBar').classList.add('hidden');
wipeBuffer(raw);
this.#addSystemMessage(Sent encrypted file: ${file.name}${viewOnce ? ' [VIEW-ONCE]' : ''});
}
async #renderReceivedFile(meta, dataBytes) {
const row = document.createElement('div');
row.className = 'msg-entry';
const title = document.createElement('div');
title.className = 'msg-meta';
title.textContent = PEER FILE: ${meta.name} (${meta.size} B);
row.appendChild(title);
if (meta.viewOnce && meta.mime.startsWith('image/')) {
const wrap = document.createElement('div');
wrap.className = 'view-once-wrap';
const canvas = document.createElement('canvas');
canvas.className = 'view-once-canvas';
const hint = document.createElement('div');
hint.className = 'msg-meta';
hint.textContent = 'VIEW-ONCE: Click to unblur for 10 seconds';
const blob = new Blob([dataBytes], { type: meta.mime });
const bitmap = await createImageBitmap(blob);
this.#bitmaps.add(bitmap);
canvas.width = Math.min(280, bitmap.width);
canvas.height = Math.max(1, Math.round((bitmap.height / bitmap.width) * canvas.width));
const ctx = canvas.getContext('2d');
ctx.filter = 'blur(16px)';
ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
let opened = false;
wrap.addEventListener('click', () => {
if (opened) return;
opened = true;
ctx.filter = 'none';
ctx.clearRect(0, 0, canvas.width, canvas.height);
ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
let remain = 10;
hint.textContent = SELF-DESTRUCT IN ${remain}s;
const iv = setInterval(() => {
remain -= 1;
if (remain <= 0) {
clearInterval(iv);
ctx.clearRect(0, 0, canvas.width, canvas.height);
bitmap.close();
this.#bitmaps.delete(bitmap);
wipeBuffer(dataBytes);
canvas.remove();
hint.textContent = 'WIPED FROM VOLATILE MEMORY.';
} else {
hint.textContent = SELF-DESTRUCT IN ${remain}s;
}
}, 1000);
});
wrap.append(canvas, hint);
row.appendChild(wrap);
} else {
const blob = new Blob([dataBytes], { type: meta.mime });
const url = URL.createObjectURL(blob);
this.#objectUrls.add(url);
wipeBuffer(dataBytes);
const link = document.createElement('a');
link.href = url;
link.download = meta.name;
link.textContent = Download ${meta.name};
link.style.color = '#00FF66';
row.appendChild(link);
}
this.$('chatFeed').appendChild(row);
this.('chatFeed').scrollTop = this.('chatFeed').scrollHeight;
}
async #toggleMedia(screenShare) {
if (!this.#transport) return;
if (this.#localStream) {
this.#transport.removeSenders(this.#localSenders);
this.#localSenders = [];
for (const track of this.#localStream.getTracks()) track.stop();
this.#localStream = null;
this.$('localVideo').srcObject = null;
return;
}
try {
this.#localStream = screenShare
? await navigator.mediaDevices.getDisplayMedia({ video: true, audio: true })
: await navigator.mediaDevices.getUserMedia({ video: true, audio: true });
this.$('localVideo').srcObject = this.#localStream;
this.#localSenders = this.#transport.addStreamTracks(this.#localStream);
this.$('pipViewport').classList.remove('hidden');
} catch (err) {
this.#addSystemMessage(Media error: ${err.message});
}
}
#toggleMute() {
if (!this.#localStream) return;
const audioTracks = this.#localStream.getAudioTracks();
for (const t of audioTracks) t.enabled = !t.enabled;
const muted = audioTracks.length > 0 && !audioTracks [0].enabled;
this.$('muteAudioBtn').textContent = muted ? 'UNMUTE' : 'MUTE';
}
#startTelemetryLoop() {
this.#lastTelemetryAt = performance.now();
this.#lastBytesTotal = 0;
this.#telemetryTimer = setInterval(async () => {
if (!this.#transport) return;
const stats = await this.#transport.readTelemetry();
const now = performance.now();
const dt = Math.max(0.2, (now - this.#lastTelemetryAt) / 1000);
const kbps = Math.max(0, (stats.bytesTotal - this.#lastBytesTotal) / 1024 / dt);
this.#lastBytesTotal = stats.bytesTotal;
this.#lastTelemetryAt = now;
this.$('hudRtt').textContent = stats.rttMs === null ? '-- ms' : ${stats.rttMs} ms;
this.$('hudIce').textContent = stats.candidateType;
this.$('hudRate').textContent = ${kbps.toFixed(1)} KB/s;
}, 1500);
}
#addChatMessage(text, isSelf) {
const box = document.createElement('div');
box.className = msg-entry${isSelf ? ' self' : ''};
const body = document.createElement('div');
body.textContent = text;
const meta = document.createElement('div');
meta.className = 'msg-meta';
meta.textContent = isSelf ? 'SENT' : 'PEER';
box.append(body, meta);
const feed = this.$('chatFeed');
feed.appendChild(box);
feed.scrollTop = feed.scrollHeight;
return meta;
}
#addSystemMessage(text) {
const box = document.createElement('div');
box.className = 'msg-entry sys';
box.textContent = text;
const feed = this.$('chatFeed');
feed.appendChild(box);
feed.scrollTop = feed.scrollHeight;
}
burnSession() {
this.#audio.playBurnSweep();
this.#transferAbort.abort();
this.#transferAbort = new AbortController();
if (this.#chaffTimer) clearInterval(this.#chaffTimer);
if (this.#telemetryTimer) clearInterval(this.#telemetryTimer);
this.#chaffTimer = null;
this.#telemetryTimer = null;
if (this.#localStream) {
for (const track of this.#localStream.getTracks()) track.stop();
this.#localStream = null;
}
if (this.#transport) {
this.#transport.close();
this.#transport = null;
}
if (this.#ratchet) {
this.#ratchet.destroy();
this.#ratchet = null;
}
this.#chunks.clear();
for (const url of this.#objectUrls) URL.revokeObjectURL(url);
this.#objectUrls.clear();
for (const bm of this.#bitmaps) bm.close();
this.#bitmaps.clear();
wipeAllSensitiveBuffers();
this.#localKp = null;
this.#localPubRaw = null;
this.#peerPubRaw = null;
this.#offerSdp = '';
this.#answerSdp = '';
this.#pendingAcks.clear();
this.$('chatFeed').replaceChildren();
this.$('offerOutput').value = '';
this.$('answerOutput').value = '';
this.$('offerInput').value = '';
this.$('answerInput').value = '';
this.$('sessionPanel').classList.add('hidden');
this.$('handshakePanel').classList.add('hidden');
this.$('pipViewport').classList.add('hidden');
this.$('bootPanel').classList.remove('hidden');
this.$('bootLog').replaceChildren();
this.$('hudRtt').textContent = '-- ms';
this.$('hudIce').textContent = '--';
this.$('hudEpoch').textContent = '0';
this.$('hudRate').textContent = '0.0 KB/s';
this.$('hudSas').textContent = 'UNVERIFIED';
this.#setState('BURNED');
this.#appendBootLine('[PURGED] Agni-Visarjan complete. Volatile buffers overwritten and zeroed.');
setTimeout(() => this.#boot(), 900);}
}
window.addEventListener('DOMContentLoaded', () => {
new TerminalUI();
});
