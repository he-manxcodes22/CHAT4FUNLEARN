# CHAT4FUNLEARN
LEARNING WITH AI

---

# LOVE-CHAT

A private two-person messaging app built with React, Vite, Express, MongoDB, and Socket.IO.

## Requirements

- Node.js 20 or newer and npm
- MongoDB (local or hosted)
- For media and calls: Cloudinary credentials and a reachable STUN/TURN service

## Run locally

1. Copy `.env.example` to `.env` and set a unique `SESSION_SECRET` and a one-time `BOOTSTRAP_SECRET`.
2. Set `MONGODB_URI` to a MongoDB instance.
3. Run `npm install`, then `npm run dev`.
4. Open `http://localhost:5173`. The first account registers with the bootstrap secret. After that, the first account creates an invitation for the second account.
5. Remove or rotate `BOOTSTRAP_SECRET` once the first account is registered.

The browser creates an ECDH key pair and encrypts the private key with a password-derived AES-GCM key before sending it to the API. Message bodies are encrypted in the browser for each pairing member. The API stores and relays ciphertext, not message plaintext. This initial design does not provide forward secrecy, and users should verify each other's displayed key fingerprints through a separate trusted channel before relying on identity authenticity. Usernames, timing, online state, read receipts, emoji reactions, and call signaling remain visible to the server.

## Current implementation boundary

Implemented: account registration/login/logout, a one-pair/two-member invitation model, protected conversation access, client-side text encryption, message history, Socket.IO message/typing/presence/call-signaling events, read receipts, and emoji reactions. Media uploads, voice-note recording, profile pictures, the calling UI, and end-to-end integration tests still need implementation before the requested feature set is complete. Do not deploy until these features and a security review are complete.

## Environment

See `.env.example`. Production deployment requires HTTPS, a strong session secret, a restricted `CLIENT_ORIGIN`, MongoDB with access controls, and a TURN service for dependable WebRTC connectivity.
