'use strict';

const PROTOCOL_VERSION = 1;
const MAX_TOKEN_CHARS = 160_000;
const MAX_TOKEN_BYTES = 120_000;
const MAX_SDP_CHARS = 80_000;
const MAX_MESSAGE_BYTES = 64 * 1024;
const MAX_BUFFERED = 1_048_576;
const LOW_BUFFERED = 262_144;
const KEM_NAME = 'ML-KEM-768';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

class ProtocolError extends Error {
  constructor(message) { super(message); this.name = 'ProtocolError'; }
}

class TokenCodec {
  static crc32c(bytes) {
    let crc = 0xffffffff;
    for (const byte of bytes) {
      crc ^= byte;
      for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ ((crc & 1) ? 0x82f63b78 : 0);
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  static toBase64Url(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
  }

  static fromBase64Url(value) {
    if (typeof value !== 'string' || value.length > MAX_TOKEN_CHARS ||
        !/^[A-Za-z0-9_-]+$/u.test(value) || value.length % 4 === 1) {
      throw new ProtocolError('Token encoding or size is invalid.');
    }
    const padded = value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4);
    let binary;
    try { binary = atob(padded); } catch { throw new ProtocolError('Token is not valid Base64URL.'); }
    if (binary.length > MAX_TOKEN_BYTES) throw new ProtocolError('Token exceeds the input limit.');
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  static async pack(object) {
    const json = encoder.encode(JSON.stringify(object));
    let body = json;
    if (typeof CompressionStream === 'function') {
      try {
        const stream = new Blob([json]).stream().pipeThrough(new CompressionStream('deflate'));
        body = new Uint8Array(await new Response(stream).arrayBuffer());
      } catch { body = json; }
    }
    const packet = new Uint8Array(1 + 4 + body.length + 4);
    packet[0] = body === json ? 0 : 1;
    new DataView(packet.buffer).setUint32(1, json.length, false);
    packet.set(body, 5);
    new DataView(packet.buffer).setUint32(packet.length - 4, this.crc32c(packet.subarray(0, packet.length - 4)), false);
    return this.toBase64Url(packet);
  }

  static async unpack(token) {
    const packet = this.fromBase64Url(token.trim());
    if (packet.length < 9) throw new ProtocolError('Token is truncated.');
    const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    const expected = view.getUint32(packet.length - 4, false);
    if (this.crc32c(packet.subarray(0, packet.length - 4)) !== expected) throw new ProtocolError('CRC-32C mismatch: token was corrupted.');
    const flag = packet[0];
    const expectedLength = view.getUint32(1, false);
    if (flag > 1 || expectedLength > MAX_TOKEN_BYTES) throw new ProtocolError('Unsupported token format or decompression limit exceeded.');
    let raw = packet.subarray(5, packet.length - 4);
    if (flag === 1) {
      if (typeof DecompressionStream !== 'function') throw new ProtocolError('This browser cannot decompress the signaling token.');
      const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream('deflate'));
      const reader = stream.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          total += value.length;
          if (total > MAX_TOKEN_BYTES || total > expectedLength) {
            await reader.cancel();
            throw new ProtocolError('Decompression limit exceeded.');
          }
          chunks.push(value);
        }
      } finally { reader.releaseLock(); }
      raw = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) { raw.set(chunk, offset); offset += chunk.length; }
    }
    if (raw.length !== expectedLength) throw new ProtocolError('Token length check failed.');
    let parsed;
    try { parsed = JSON.parse(decoder.decode(raw)); } catch { throw new ProtocolError('Token payload is malformed.'); }
    if (!parsed || parsed.v !== PROTOCOL_VERSION || !['offer', 'answer'].includes(parsed.kind)) {
      throw new ProtocolError('Unsupported signaling protocol.');
    }
    if (typeof parsed.sdp !== 'string' || parsed.sdp.length > MAX_SDP_CHARS ||
        !parsed.sdp.startsWith('v=0\r\n') || !parsed.sdp.includes('a=fingerprint:')) {
      throw new ProtocolError('SDP is malformed or exceeds the size limit.');
    }
    return parsed;
  }
}

class CryptoEngine {
  static async selfTest() {
    if (!globalThis.isSecureContext || !crypto?.subtle || !crypto?.getRandomValues) {
      throw new ProtocolError('A secure context (HTTPS or localhost) and WebCrypto are required.');
    }
    crypto.getRandomValues(new Uint8Array(32));
    const ecdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
    const aes = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const pq = await this.kemSupport();
    return { ecdh, aes, pq };
  }

  static async kemSupport() {
    try {
      if (typeof SubtleCrypto.supports === 'function' &&
          !SubtleCrypto.supports('generateKey', KEM_NAME)) return false;
      const pair = await crypto.subtle.generateKey(KEM_NAME, false, ['encapsulateBits', 'decapsulateBits']);
      const pub = await crypto.subtle.exportKey('raw-public', pair.publicKey);
      if (pub.byteLength !== 1184) return false;
      return true;
    } catch { return false; }
  }

  static async generateIdentity() {
    const ecdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
    const kem = await crypto.subtle.generateKey(KEM_NAME, false, ['encapsulateBits', 'decapsulateBits']);
    const kemPublic = new Uint8Array(await crypto.subtle.exportKey('raw-public', kem.publicKey));
    const ecdhPublic = new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
    return { ecdh, kem, kemPublic, ecdhPublic };
  }

  static async importEcdhPublic(raw) {
    if (!(raw instanceof Uint8Array) || raw.length !== 97 || raw[0] !== 4) throw new ProtocolError('Invalid P-384 public key.');
    return crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-384' }, true, []);
  }

  static async deriveEcdh(privateKey, peerRaw) {
    const peer = await this.importEcdhPublic(peerRaw);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 384));
  }

  static async importKemPublic(raw) {
    if (!(raw instanceof Uint8Array) || raw.length !== 1184) throw new ProtocolError('Invalid ML-KEM-768 public key length.');
    return crypto.subtle.importKey('raw-public', raw, KEM_NAME, true, ['encapsulateBits']);
  }

  static async encapsulate(peerKemRaw) {
    const key = await this.importKemPublic(peerKemRaw);
    const result = await crypto.subtle.encapsulateBits(KEM_NAME, key);
    const secret = new Uint8Array(result.sharedSecret);
    const ciphertext = new Uint8Array(result.ciphertext);
    if (secret.length !== 32 || ciphertext.length !== 1088) throw new ProtocolError('Unexpected ML-KEM-768 output dimensions.');
    return { secret, ciphertext };
  }

  static async decapsulate(privateKey, ciphertext) {
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== 1088) throw new ProtocolError('Invalid ML-KEM-768 ciphertext length.');
    return new Uint8Array(await crypto.subtle.decapsulateBits(KEM_NAME, privateKey, ciphertext));
  }

  static async deriveRoot(ecdhSecret, kemSecret, transcript, sortedKeys) {
    const material = new Uint8Array(ecdhSecret.length + kemSecret.length + transcript.length + sortedKeys.length);
    let offset = 0;
    for (const part of [ecdhSecret, kemSecret, transcript, sortedKeys]) { material.set(part, offset); offset += part.length; }
    const base = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveKey', 'deriveBits']);
    const salt = await crypto.subtle.digest('SHA-384', encoder.encode('MOUNAM-HYBRID-SALT-v1'));
    const root = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-384', salt, info: encoder.encode('MOUNAM-ROOT-v1') }, base, 384);
    material.fill(0);
    return new Uint8Array(root);
  }

  static async digest(bytes) { return new Uint8Array(await crypto.subtle.digest('SHA-384', bytes)); }

  static async deriveChain(root, label) {
    const key = await crypto.subtle.importKey('raw', root, { name: 'HMAC', hash: 'SHA-384' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(`MOUNAM-CHAIN-${label}-v1`)));
  }

  static async hmac(chain, label) {
    const key = await crypto.subtle.importKey('raw', chain, { name: 'HMAC', hash: 'SHA-384' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(label)));
  }

  static async aesKey(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }
}

class RatchetSession {
  #tx;
  #rx;
  #txSeq = 0n;
  #rxSeq = 0n;
  #burned = false;
  #keys = new Set();

  constructor(root, initiator) {
    this.initiator = initiator;
    this.epoch = 0;
    this.#tx = null;
    this.#rx = null;
    this.ready = this.#initialize(root);
  }

  async #initialize(root) {
    const a = await CryptoEngine.deriveChain(root, 'initiator-to-responder');
    const b = await CryptoEngine.deriveChain(root, 'responder-to-initiator');
    this.#tx = this.initiator ? a : b;
    this.#rx = this.initiator ? b : a;
    root.fill(0);
  }

  async #messageKey(chain, sequence, direction) {
    const keyBytes = await CryptoEngine.hmac(chain, `MOUNAM-MSG-${direction}-${sequence}`);
    const next = await CryptoEngine.hmac(chain, `MOUNAM-NEXT-${direction}-${sequence}`);
    return { key: await CryptoEngine.aesKey(keyBytes.subarray(0, 32)), next, keyBytes };
  }

  async encrypt(type, plaintext) {
    await this.ready;
    if (this.#burned) throw new ProtocolError('Session is burned.');
    if (!(plaintext instanceof Uint8Array) || plaintext.length > MAX_MESSAGE_BYTES) throw new ProtocolError('Payload exceeds the message limit.');
    if (this.#txSeq > 0xffffffffffffffffn) throw new ProtocolError('Sequence exhausted; establish a new session.');
    const seq = this.#txSeq++;
    const direction = this.initiator ? 'i2r' : 'r2i';
    const { key, next, keyBytes } = await this.#messageKey(this.#tx, seq, direction);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = new Uint8Array(1 + 1 + 4 + 8);
    const view = new DataView(aad.buffer);
    aad[0] = PROTOCOL_VERSION; aad[1] = type; view.setUint32(2, this.epoch, false); view.setBigUint64(6, seq, false);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, plaintext));
    this.#tx.fill(0); this.#tx = next; keyBytes.fill(0);
    return { v: PROTOCOL_VERSION, type, epoch: this.epoch, seq: seq.toString(), iv: TokenCodec.toBase64Url(iv), aad: TokenCodec.toBase64Url(aad), data: TokenCodec.toBase64Url(ciphertext) };
  }

  async decrypt(packet) {
    await this.ready;
    if (this.#burned) throw new ProtocolError('Session is burned.');
    if (!packet || packet.v !== PROTOCOL_VERSION || packet.epoch !== this.epoch ||
        !Number.isInteger(packet.type) || typeof packet.seq !== 'string' || !/^(0|[1-9][0-9]{0,19})$/u.test(packet.seq)) {
      throw new ProtocolError('Malformed encrypted frame.');
    }
    const seq = BigInt(packet.seq);
    if (seq !== this.#rxSeq) throw new ProtocolError('Out-of-order, duplicate, or replayed frame rejected.');
    const direction = this.initiator ? 'r2i' : 'i2r';
    const { key, next, keyBytes } = await this.#messageKey(this.#rx, seq, direction);
    const iv = TokenCodec.fromBase64Url(packet.iv);
    const aad = TokenCodec.fromBase64Url(packet.aad);
    const data = TokenCodec.fromBase64Url(packet.data);
    if (iv.length !== 12 || aad.length !== 14 || data.length < 16 || data.length > MAX_MESSAGE_BYTES + 16) throw new ProtocolError('Encrypted frame dimensions invalid.');
    const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
    if (aad[0] !== PROTOCOL_VERSION || aad[1] !== packet.type || view.getUint32(2, false) !== packet.epoch || view.getBigUint64(6, false) !== seq) {
      throw new ProtocolError('AAD does not match frame header.');
    }
    let plain;
    try { plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, data)); }
    catch { keyBytes.fill(0); next.fill(0); throw new ProtocolError('Authentication failed.'); }
    this.#rx.fill(0); this.#rx = next; keyBytes.fill(0); this.#rxSeq++;
    return plain;
  }

  burn() {
    this.#burned = true;
    this.#tx?.fill(0); this.#rx?.fill(0);
    this.#tx = null; this.#rx = null;
    this.#keys.clear();
  }
}

class WebRTCTransport extends EventTarget {
  constructor() {
    super();
    this.pc = new RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.l.google.com:19302'] }] });
    this.channel = null;
    this.abort = new AbortController();
    this.pc.addEventListener('connectionstatechange', () => this.dispatchEvent(new Event('state')), { signal: this.abort.signal });
    this.pc.addEventListener('iceconnectionstatechange', () => this.dispatchEvent(new Event('state')), { signal: this.abort.signal });
    this.pc.addEventListener('datachannel', event => {
      if (this.channel) { event.channel.close(); return; }
      this.attachChannel(event.channel);
    }, { signal: this.abort.signal });
  }

  attachChannel(channel) {
    this.channel = channel;
    channel.binaryType = 'arraybuffer';
    channel.bufferedAmountLowThreshold = LOW_BUFFERED;
    channel.addEventListener('open', () => this.dispatchEvent(new Event('open')), { signal: this.abort.signal });
    channel.addEventListener('message', event => this.dispatchEvent(new MessageEvent('data', { data: event.data })), { signal: this.abort.signal });
    channel.addEventListener('close', () => this.dispatchEvent(new Event('state')), { signal: this.abort.signal });
    channel.addEventListener('error', () => this.dispatchEvent(new Event('state')), { signal: this.abort.signal });
  }

  createInitiatorChannel() {
    if (this.channel) throw new ProtocolError('Data channel already exists.');
    this.attachChannel(this.pc.createDataChannel('mounam-v1', { ordered: true }));
  }

  async waitIce(timeoutMs = 12000) {
    if (this.pc.iceGatheringState === 'complete') return;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { cleanup(); reject(new ProtocolError('ICE gathering timed out. Retry on a more stable network.')); }, timeoutMs);
      const cleanup = () => { clearTimeout(timer); this.pc.removeEventListener('icegatheringstatechange', check); };
      const check = () => { if (this.pc.iceGatheringState === 'complete') { cleanup(); resolve(); } };
      this.pc.addEventListener('icegatheringstatechange', check);
      check();
    });
  }

  async send(value, signal) {
    if (!this.channel || this.channel.readyState !== 'open') throw new ProtocolError('Peer data channel is not open.');
    const data = encoder.encode(JSON.stringify(value));
    if (data.length > MAX_MESSAGE_BYTES + 4096) throw new ProtocolError('Wire frame too large.');
    if (this.channel.bufferedAmount > MAX_BUFFERED) {
      await new Promise((resolve, reject) => {
        const cleanup = () => {
          this.channel?.removeEventListener('bufferedamountlow', ready);
          signal?.removeEventListener('abort', aborted);
        };
        const ready = () => { cleanup(); resolve(); };
        const aborted = () => { cleanup(); reject(new DOMException('Send aborted', 'AbortError')); };
        this.channel.addEventListener('bufferedamountlow', ready, { once: true });
        signal?.addEventListener('abort', aborted, { once: true });
        if (signal?.aborted) aborted();
      });
    }
    this.channel.send(data);
    return data.length;
  }

  close() {
    this.abort.abort();
    try { this.channel?.close(); } catch {}
    try { this.pc.close(); } catch {}
    this.channel = null;
  }
}

class ChunkTransferManager {
  constructor(transport, ratchet) { this.transport = transport; this.ratchet = ratchet; }
  async sendFile(file, signal, progress) {
    if (!(file instanceof File) || file.size > 25 * 1024 * 1024) throw new ProtocolError('File must be 25 MiB or smaller.');
    const transferId = TokenCodec.toBase64Url(crypto.getRandomValues(new Uint8Array(12)));
    const chunkSize = 48 * 1024;
    const total = Math.ceil(file.size / chunkSize);
    await this.transport.send({ control: 'file-start', id: transferId, name: file.name.slice(0, 120), size: file.size, total, type: file.type.slice(0, 100) }, signal);
    for (let index = 0; index < total; index++) {
      if (signal?.aborted) throw new DOMException('Transfer aborted', 'AbortError');
      const bytes = new Uint8Array(await file.slice(index * chunkSize, (index + 1) * chunkSize).arrayBuffer());
      const encrypted = await this.ratchet.encrypt(2, bytes);
      bytes.fill(0);
      await this.transport.send({ control: 'file-chunk', id: transferId, index, encrypted }, signal);
      progress?.((index + 1) / total);
    }
    await this.transport.send({ control: 'file-end', id: transferId }, signal);
  }
}

class SynthAudio {
  static tick() {
    try {
      const context = new AudioContext();
      const oscillator = context.createOscillator();
      const gain = context.createGain();
      oscillator.frequency.value = 720;
      gain.gain.setValueAtTime(0.025, context.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.0001, context.currentTime + 0.045);
      oscillator.connect(gain).connect(context.destination);
      oscillator.start(); oscillator.stop(context.currentTime + 0.05);
      oscillator.addEventListener('ended', () => context.close(), { once: true });
    } catch {}
  }
}

class TerminalUI {
  constructor() {
    this.state = 'BOOT';
    this.transport = null;
    this.identity = null;
    this.ratchet = null;
    this.transfer = null;
    this.role = null;
    this.token = '';
    this.peerKemCiphertext = null;
    this.bytesSent = 0;
    this.abort = new AbortController();
    this.pendingFiles = new Map();
    this.$ = id => document.getElementById(id);
    this.bind();
  }

  setState(next) {
    const allowed = {
      BOOT: ['IDLE', 'BURNED'], IDLE: ['GATHERING', 'BURNED'],
      GATHERING: ['HANDSHAKE', 'IDLE', 'BURNED'],
      HANDSHAKE: ['VERIFIED', 'IDLE', 'BURNED'],
      VERIFIED: ['BURNED'], BURNED: []
    };
    if (!allowed[this.state]?.includes(next)) throw new ProtocolError(`Illegal state transition ${this.state} → ${next}`);
    this.state = next;
    this.$('statePill').textContent = next;
  }

  bind() {
    const s = this.abort.signal;
    this.$('createOffer').addEventListener('click', () => this.createOffer().catch(e => this.fail(e)), { signal: s });
    this.$('createAnswer').addEventListener('click', () => this.createAnswer().catch(e => this.fail(e)), { signal: s });
    this.$('applyToken').addEventListener('click', () => this.applyToken().catch(e => this.fail(e)), { signal: s });
    this.$('copyToken').addEventListener('click', () => this.copyToken().catch(e => this.fail(e)), { signal: s });
    this.$('chatForm').addEventListener('submit', e => { e.preventDefault(); this.sendMessage().catch(err => this.fail(err)); }, { signal: s });
    this.$('verifyButton').addEventListener('click', () => this.verify(), { signal: s });
    this.$('burnButton').addEventListener('click', () => this.burn('Manual emergency burn.'), { signal: s });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        const now = Date.now();
        if (this.lastEsc && now - this.lastEsc < 800) this.burn('Double-Escape emergency burn.');
        this.lastEsc = now;
      }
    }, { signal: s });
  }

  async boot() {
    const caps = await CryptoEngine.selfTest();
    this.identity = await CryptoEngine.generateIdentity();
    this.$('capWebCrypto').textContent = 'WebCrypto: available';
    this.$('capEcdh').textContent = 'P-384 ECDH: available';
    this.$('capAead').textContent = 'AES-256-GCM: available';
    this.$('capKem').textContent = caps.pq ? 'ML-KEM-768: available (native WebCrypto)' : 'ML-KEM-768: unavailable';
    this.$('capKem').classList.toggle('ok', caps.pq);
    this.$('suitePill').textContent = caps.pq ? 'PQ SUITE: ML-KEM-768 + P-384' : 'PQ SUITE: UNAVAILABLE';
    if (!caps.pq) throw new ProtocolError('Native ML-KEM-768 is unavailable. Mounam refuses a classical downgrade.');
    this.setState('IDLE');
    this.$('notice').textContent = 'Ready. Create an offer or join using a peer offer token. Both participants must compare the transcript fingerprint.';
    this.$('createOffer').disabled = false;
    this.$('createAnswer').disabled = false;
  }

  async createOffer() {
    if (this.state !== 'IDLE') throw new ProtocolError('A session is already active.');
    this.role = 'initiator';
    this.setState('GATHERING');
    this.transport = new WebRTCTransport();
    this.transport.createInitiatorChannel();
    const offer = await this.transport.pc.createOffer();
    await this.transport.pc.setLocalDescription(offer);
    await this.transport.waitIce();
    const packet = {
      v: PROTOCOL_VERSION, kind: 'offer', sdp: this.transport.pc.localDescription.sdp,
      ecdh: TokenCodec.toBase64Url(this.identity.ecdhPublic),
      kem: TokenCodec.toBase64Url(this.identity.kemPublic),
      suite: 'P384-MLKEM768-HKDF384-AES256GCM'
    };
    this.token = await TokenCodec.pack(packet);
    this.$('tokenOutput').value = this.token;
    this.$('copyToken').disabled = false;
    this.$('applyToken').disabled = false;
    this.setState('HANDSHAKE');
    this.hookTransport();
    this.$('notice').textContent = 'Offer generated. Send your token to the peer, then paste their answer token.';
  }

  async createAnswer() {
    if (this.state !== 'IDLE') throw new ProtocolError('A session is already active.');
    const raw = this.$('tokenInput').value.trim();
    if (!raw) throw new ProtocolError('Paste the initiator offer token first.');
    const offer = await TokenCodec.unpack(raw);
    if (offer.kind !== 'offer' || offer.suite !== 'P384-MLKEM768-HKDF384-AES256GCM') throw new ProtocolError('Offer suite is not accepted.');
    this.role = 'responder';
    this.setState('GATHERING');
    this.transport = new WebRTCTransport();
    await this.transport.pc.setRemoteDescription({ type: 'offer', sdp: offer.sdp });
    const peerEcdh = TokenCodec.fromBase64Url(offer.ecdh);
    const ecdhSecret = await CryptoEngine.deriveEcdh(this.identity.ecdh.privateKey, peerEcdh);
    const kem = await CryptoEngine.encapsulate(TokenCodec.fromBase64Url(offer.kem));
    this.peerKemCiphertext = kem.ciphertext;
    const answer = await this.transport.pc.createAnswer();
    await this.transport.pc.setLocalDescription(answer);
    await this.transport.waitIce();
    const packet = {
      v: PROTOCOL_VERSION, kind: 'answer', sdp: this.transport.pc.localDescription.sdp,
      ecdh: TokenCodec.toBase64Url(this.identity.ecdhPublic),
      kemCiphertext: TokenCodec.toBase64Url(kem.ciphertext),
      suite: offer.suite
    };
    this.token = await TokenCodec.pack(packet);
    this.$('tokenOutput').value = this.token;
    this.$('copyToken').disabled = false;
    this.$('applyToken').disabled = true;
    const transcript = await this.transcriptBytes(offer, packet);
    const sortedKeys = this.sortedKeys(peerEcdh, this.identity.ecdhPublic);
    const root = await CryptoEngine.deriveRoot(ecdhSecret, kem.secret, transcript, sortedKeys);
    ecdhSecret.fill(0); kem.secret.fill(0);
    const fingerprint = await CryptoEngine.digest(root);
    await this.installRatchet(root, false, fingerprint);
    this.setState('HANDSHAKE');
    this.hookTransport();
    this.$('notice').textContent = 'Answer generated. Send your answer token to the initiator. Await channel and compare fingerprint.';
  }

  async applyToken() {
    if (this.role !== 'initiator' || this.state !== 'HANDSHAKE') throw new ProtocolError('Only the initiator can process an answer token here.');
    const answer = await TokenCodec.unpack(this.$('tokenInput').value);
    if (answer.kind !== 'answer' || answer.suite !== 'P384-MLKEM768-HKDF384-AES256GCM') throw new ProtocolError('Answer suite mismatch.');
    await this.transport.pc.setRemoteDescription({ type: 'answer', sdp: answer.sdp });
    const ecdhSecret = await CryptoEngine.deriveEcdh(this.identity.ecdh.privateKey, TokenCodec.fromBase64Url(answer.ecdh));
    const kemSecret = await CryptoEngine.decapsulate(this.identity.kem.privateKey, TokenCodec.fromBase64Url(answer.kemCiphertext));
    const offer = {
      v: PROTOCOL_VERSION, kind: 'offer', sdp: this.transport.pc.localDescription.sdp,
      ecdh: TokenCodec.toBase64Url(this.identity.ecdhPublic),
      kem: TokenCodec.toBase64Url(this.identity.kemPublic),
      suite: answer.suite
    };
    const transcript = await this.transcriptBytes(offer, answer);
    const sortedKeys = this.sortedKeys(this.identity.ecdhPublic, TokenCodec.fromBase64Url(answer.ecdh));
    const root = await CryptoEngine.deriveRoot(ecdhSecret, kemSecret, transcript, sortedKeys);
    ecdhSecret.fill(0); kemSecret.fill(0);
    const fingerprint = await CryptoEngine.digest(root);
    await this.installRatchet(root, true, fingerprint);
    this.$('applyToken').disabled = true;
    this.$('notice').textContent = 'Answer accepted. Waiting for the data channel to open.';
  }

  sortedKeys(a, b) {
    const first = TokenCodec.toBase64Url(a);
    const second = TokenCodec.toBase64Url(b);
    return encoder.encode([first, second].sort().join('|'));
  }

  async transcriptBytes(offer, answer) {
    const canonical = encoder.encode(JSON.stringify({
      v: PROTOCOL_VERSION, suite: 'P384-MLKEM768-HKDF384-AES256GCM',
      offer: { sdp: offer.sdp, ecdh: offer.ecdh, kem: offer.kem },
      answer: { sdp: answer.sdp, ecdh: answer.ecdh, kemCiphertext: answer.kemCiphertext }
    }));
    return CryptoEngine.digest(canonical);
  }

  async installRatchet(root, initiator, fingerprint) {
    this.ratchet?.burn();
    this.ratchet = new RatchetSession(root, initiator);
    await this.ratchet.ready;
    this.transfer = new ChunkTransferManager(this.transport, this.ratchet);
    const digest = fingerprint;
    const decimal = BigInt('0x' + Array.from(digest.subarray(0, 25), b => b.toString(16).padStart(2, '0')).join('')).toString().padStart(60, '0').slice(-60);
    this.$('safetyNumber').textContent = decimal.match(/.{1,5}/gu).join(' ');
    const syllables = ['ka','kha','ga','gha','ṅa','ca','cha','ja','jha','ña','ṭa','ṭha','ḍa','ḍha','ṇa','ta','tha','da','dha','na','pa','pha','ba','bha','ma','ya','ra','la','va','śa','ṣa','sa','ha'];
    this.$('mantra').textContent = Array.from(digest.subarray(0, 12), b => syllables[b % syllables.length]).join(' · ');
    digest.fill(0);
    this.$('verifyButton').disabled = false;
  }

  hookTransport() {
    this.transport.addEventListener('open', () => {
      this.$('connectionLed').classList.add('on');
      this.$('notice').textContent = 'Encrypted data channel open. Compare the fingerprint before marking the session verified.';
      this.$('metricConnection').textContent = 'connected';
      this.$('messageInput').disabled = false;
      this.$('sendButton').disabled = false;
      this.startTelemetry();
    });
    this.transport.addEventListener('data', event => this.onData(event.data).catch(e => this.fail(e)));
    this.transport.addEventListener('state', () => {
      this.$('metricConnection').textContent = this.transport?.pc.connectionState || 'closed';
      if (this.transport?.pc.connectionState === 'failed' || this.transport?.pc.connectionState === 'disconnected') {
        this.$('connectionLed').classList.remove('on');
      }
    });
  }

  async onData(raw) {
    if (!(raw instanceof ArrayBuffer) || raw.byteLength > MAX_MESSAGE_BYTES + 8192) throw new ProtocolError('Incoming frame exceeds limit.');
    let packet;
    try { packet = JSON.parse(decoder.decode(new Uint8Array(raw))); } catch { throw new ProtocolError('Malformed incoming frame.'); }
    if (packet.control === 'file-start') {
      if (typeof packet.id !== 'string' || packet.id.length > 40 || !Number.isInteger(packet.total) || packet.total < 0 || packet.total > 600 || !Number.isInteger(packet.size) || packet.size > 25 * 1024 * 1024) throw new ProtocolError('Invalid file metadata.');
      this.pendingFiles.set(packet.id, { meta: packet, chunks: [], received: 0 });
      this.addMessage(`Incoming file: ${packet.name} (${packet.size} bytes)`, false);
      return;
    }
    if (packet.control === 'file-chunk') {
      const transfer = this.pendingFiles.get(packet.id);
      if (!transfer || packet.index !== transfer.received) throw new ProtocolError('Unexpected file chunk.');
      const plain = await this.ratchet.decrypt(packet.encrypted);
      transfer.chunks.push(plain); transfer.received++;
      return;
    }
    if (packet.control === 'file-end') {
      const transfer = this.pendingFiles.get(packet.id);
      if (!transfer || transfer.received !== transfer.meta.total) throw new ProtocolError('Incomplete file transfer.');
      const blob = new Blob(transfer.chunks, { type: transfer.meta.type || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url; link.download = transfer.meta.name.replace(/[\\/:*?"<>|]/gu, '_').slice(0, 120);
      link.textContent = `Download received file: ${link.download}`;
      link.className = 'download-link';
      this.$('chatLog').append(link);
      this.pendingFiles.delete(packet.id);
      return;
    }
    if (!packet.encrypted) throw new ProtocolError('Unknown application frame.');
    const plain = await this.ratchet.decrypt(packet.encrypted);
    if (packet.control === 'chat') {
      const text = decoder.decode(plain);
      this.addMessage(text, false);
      plain.fill(0);
    } else {
      plain.fill(0);
    }
  }

  async sendMessage() {
    if (!this.ratchet || !this.transport?.channel || this.transport.channel.readyState !== 'open') throw new ProtocolError('Secure channel is not ready.');
    const input = this.$('messageInput');
    const text = input.value.trim();
    if (!text) return;
    const bytes = encoder.encode(text);
    if (bytes.length > MAX_MESSAGE_BYTES) throw new ProtocolError('Message too large.');
    const encrypted = await this.ratchet.encrypt(1, bytes);
    bytes.fill(0);
    const size = await this.transport.send({ control: 'chat', encrypted });
    this.bytesSent += size;
    this.addMessage(text, true);
    input.value = '';
    SynthAudio.tick();
  }

  addMessage(text, mine) {
    const item = document.createElement('div');
    item.className = mine ? 'message mine' : 'message';
    const meta = document.createElement('small');
    meta.textContent = mine ? 'YOU / ENCRYPTED' : 'PEER / DECRYPTED';
    const body = document.createElement('span');
    body.textContent = text;
    item.append(meta, body);
    this.$('chatLog').append(item);
    this.$('chatLog').scrollTop = this.$('chatLog').scrollHeight;
  }

  verify() {
    if (this.state !== 'HANDSHAKE') return;
    this.setState('VERIFIED');
    this.$('verifiedLabel').textContent = 'LOCALLY MARKED VERIFIED';
    this.$('verifiedLabel').classList.add('ok');
    this.$('notice').textContent = 'You marked the fingerprint verified. This is a local acknowledgement; it cannot prove the peer identity without an independently authenticated comparison.';
  }

  async copyToken() {
    if (!this.token) throw new ProtocolError('No token is available.');
    await navigator.clipboard.writeText(this.token);
    this.$('notice').textContent = 'Signaling token copied.';
  }

  startTelemetry() {
    const poll = async () => {
      if (!this.transport || this.state === 'BURNED') return;
      try {
        const stats = await this.transport.pc.getStats();
        for (const report of stats.values()) {
          if (report.type === 'candidate-pair' && report.state === 'succeeded' && report.nominated) {
            this.$('metricRtt').textContent = report.currentRoundTripTime == null ? '—' : `${Math.round(report.currentRoundTripTime * 1000)} ms`;
            const local = stats.get(report.localCandidateId);
            const remote = stats.get(report.remoteCandidateId);
            this.$('metricPair').textContent = `${local?.candidateType || '?'} / ${remote?.candidateType || '?'}`;
          }
        }
        this.$('metricConnection').textContent = this.transport.pc.connectionState;
        this.$('metricBytes').textContent = `${this.bytesSent.toLocaleString()} B`;
        this.$('metricSuite').textContent = 'P-384 + ML-KEM-768';
      } catch {}
      if (this.state !== 'BURNED') setTimeout(poll, 2000);
    };
    poll();
  }

  fail(error) {
    const message = error instanceof Error ? error.message : 'Unexpected failure.';
    this.$('notice').textContent = `ERROR: ${message}`;
    if (this.state === 'GATHERING') this.setState('IDLE');
  }

  burn(reason) {
    if (this.state === 'BURNED') return;
    this.ratchet?.burn();
    this.transport?.close();
    this.abort.abort();
    if (this.identity) {
      this.identity.ecdh = null; this.identity.kem = null;
      this.identity.ecdhPublic?.fill(0); this.identity.kemPublic?.fill(0);
      this.identity = null;
    }
    this.peerKemCiphertext?.fill(0);
    this.peerKemCiphertext = null;
    for (const transfer of this.pendingFiles.values()) {
      for (const chunk of transfer.chunks) chunk.fill(0);
    }
    this.pendingFiles.clear();
    this.token = '';
    this.$('tokenInput').value = '';
    this.$('tokenOutput').value = '';
    this.$('messageInput').value = '';
    this.$('messageInput').disabled = true;
    this.$('sendButton').disabled = true;
    this.$('createOffer').disabled = true;
    this.$('createAnswer').disabled = true;
    this.$('applyToken').disabled = true;
    this.$('copyToken').disabled = true;
    this.$('verifyButton').disabled = true;
    this.$('safetyNumber').textContent = 'BURNED';
    this.$('mantra').textContent = 'मौनम्';
    this.$('chatLog').replaceChildren();
    this.$('notice').textContent = `${reason} Best-effort cleanup completed. JavaScript strings, browser internals, OS caches, screenshots, and garbage-collected copies cannot be reliably zeroized. Reload the page to start a new session.`;
    this.$('statePill').textContent = 'BURNED';
    this.state = 'BURNED';
    this.$('connectionLed').classList.remove('on');
    this.$('verifiedLabel').textContent = 'BURNED';
  }
}

const app = new TerminalUI();
app.boot().catch(error => {
  document.getElementById('notice').textContent = `SECURITY BOOT FAILURE: ${error.message}`;
  document.getElementById('statePill').textContent = 'LOCKED';
  document.getElementById('createOffer').disabled = true;
  document.getElementById('createAnswer').disabled = true;
});
