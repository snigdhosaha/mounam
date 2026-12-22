# Mounam (মৌনম)

**Zero-trace, serverless peer-to-peer ephemeral messaging, file transfer, and live WebRTC media terminal.**

Mounam runs purely as static assets (`index.html`, `style.css`, `app.js`, and `_headers`) with zero external runtime dependencies, zero backend servers, zero signaling infrastructure, and zero persistent client storage APIs (`localStorage`, `sessionStorage`, `IndexedDB`, Cache API, service workers, and cookies are unused).

## Key Features

- **Serverless WebRTC Signaling (`TokenCodec`)**: Gathers ICE candidates into an ordered, reliable `RTCDataChannel`, filters SDP down to allowlisted session/candidate lines, compresses with `CompressionStream('deflate-raw')` (with bounded decompression against zip bombs), signs with Castagnoli CRC-32C, and formats unpadded Base64URL tokens alongside 8×8 visual hashes and numbered fountain-style display chunks.
- **Transcript-Bound Ratcheting (`CryptoEngine` & `RatchetSession`)**: Layers Web Crypto ECDH (P-384) + HKDF-SHA-384 + AES-256-GCM on top of WebRTC DTLS-SRTP. Root keys bind the canonical Offer/Answer SDP transcript hash and sorted public keys. Per-message chain ratcheting derives single-use non-extractable keys, paired with periodic or manual P-384 DH re-keying, structured AAD replay checks, and an optional hook (`registerPqProvider`) for attaching an ML-KEM-768 implementation without mislabeling active suites.
- **Commit-Reveal SAS Verification**: Exchanges `SHA-256(pubKey || nonce256)` commitments before revealing nonces, rendering both a 60-digit numeric Safety Number and a phonetic Vedic syllable mantra for out-of-band verification.
- **Traffic-Shape Obfuscation**: Pads inner plaintexts with a 2-byte big-endian length prefix into PADMÉ buckets (`256 B`, `1 KB`, `4 KB`, `16 KB`) or fixed bucket sizes, with optional encrypted `CHAFF` dummy frames.
- **Chunked Transfers & Live Media (`ChunkTransferManager` & `WebRTCTransport`)**: Transfers binary files in 12 KB plaintext chunks with SCTP `bufferedAmountLowThreshold` backpressure, supports 10-second View-Once image rendering via `ImageBitmap` + `<canvas>`, exposes live `getStats()` telemetry, and supports camera/mic and screen-share tracks in a collapsible PiP panel.
- **Agni-Visarjan Zeroization (`[अग्नि-विसर्जन / BURN]` or double-`Esc`)**: Overwrites tracked `Uint8Array` buffers with CSPRNG bytes followed by `.fill(0)`, closes active `ImageBitmap` instances, revokes `blob:` URLs, stops media tracks, aborts listeners, closes `RTCPeerConnection`, and resets the DOM.

## Security Boundaries & Honest Limitations

- **DOM & Network Hardening**: Dynamic UI nodes are built with `document.createElement` and `textContent`. Both `<meta http-equiv="Content-Security-Policy">` and `_headers` enforce `connect-src 'none'`, blocking `fetch`, `XMLHttpRequest`, `WebSocket`, and `sendBeacon` while allowing WebRTC ICE/STUN traffic.
- **JavaScript Memory Model**: Tracked byte arrays are explicitly wiped on burn, but JavaScript strings (`DOMString`) are immutable and reclaimed by the browser garbage collector on its own schedule; plaintext placed in `<input>` elements or text nodes cannot be guaranteed wiped from physical RAM by page script alone.
- **Mid-Session Media Renegotiation**: Because signaling is offline and manual, adding new media tracks after initial connection requires exchanging updated SDP descriptions if the peer's browser requires renegotiation.

## Repository Layout

```text
.
├── index.html   # Strict CSP shell, handshake tabs, workspace, SAS modal, PiP viewport
├── style.css    # Sanatani cyber-terminal theme (100dvh grid, CRT overlay, responsive layout)
├── app.js       # TokenCodec, CryptoEngine, RatchetSession, WebRTCTransport, ChunkTransferManager, SynthAudio, TerminalUI

