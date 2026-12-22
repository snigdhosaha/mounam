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
const SAS_COMMIT_DOMAIN =
