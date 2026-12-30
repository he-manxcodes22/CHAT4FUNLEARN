const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64(bytes: ArrayBuffer | Uint8Array): string {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  data.forEach((byte) => { binary += String.fromCharCode(byte); });
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

export async function keyFingerprint(publicKey: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", fromBase64(publicKey)));
  return Array.from(digest.slice(0, 12), (byte) => byte.toString(16).padStart(2, "0")).join("").match(/.{1,4}/g)?.join(" ") ?? "";
}

export type EncryptedPrivateKey = { ciphertext: string; iv: string; salt: string };
export type Envelope = { recipientId: string; iv: string; ciphertext: string };

async function passwordKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations: 600_000, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function createIdentity(password: string): Promise<{ publicKey: string; encryptedPrivateKey: EncryptedPrivateKey }> {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  const publicBytes = await crypto.subtle.exportKey("raw", pair.publicKey);
  const privateBytes = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappingKey = await passwordKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrappingKey, privateBytes);
  return {
    publicKey: toBase64(publicBytes),
    encryptedPrivateKey: { ciphertext: toBase64(ciphertext), iv: toBase64(iv), salt: toBase64(salt) },
  };
}

export async function unlockIdentity(password: string, stored: EncryptedPrivateKey): Promise<CryptoKey> {
  const key = await passwordKey(password, fromBase64(stored.salt));
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(stored.iv) as BufferSource },
    key,
    fromBase64(stored.ciphertext) as BufferSource,
  );
  return crypto.subtle.importKey("pkcs8", plaintext, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
}

async function conversationKey(privateKey: CryptoKey, publicKey: string, pairingId: string): Promise<CryptoKey> {
  const peerKey = await crypto.subtle.importKey(
    "raw",
    fromBase64(publicKey) as BufferSource,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, privateKey, 256);
  const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: encoder.encode(pairingId), info: encoder.encode("LOVE-CHAT message v1") },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptForMembers(
  text: string,
  privateKey: CryptoKey,
  members: Array<{ id: string; publicKey: string }>,
  pairingId: string,
): Promise<Envelope[]> {
  return Promise.all(members.map(async (member) => {
    const key = await conversationKey(privateKey, member.publicKey, pairingId);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(text));
    return { recipientId: member.id, iv: toBase64(iv), ciphertext: toBase64(ciphertext) };
  }));
}

export async function decryptEnvelope(
  envelope: Envelope,
  privateKey: CryptoKey,
  senderPublicKey: string,
  pairingId: string,
): Promise<string> {
  const key = await conversationKey(privateKey, senderPublicKey, pairingId);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(envelope.iv) as BufferSource },
    key,
    fromBase64(envelope.ciphertext) as BufferSource,
  );
  return decoder.decode(plaintext);
}
