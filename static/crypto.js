// All cryptography (Web Crypto API). Runs in the browser, and in Node for the tests.
const RSA = { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };

export const toB64 = buf => {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
export const fromB64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));

// extractable=false: the private key cannot be exported. The public key always can.
export const newKeyPair = () => crypto.subtle.generateKey(RSA, false, ["encrypt", "decrypt"]);
export const exportPublic = async key => toB64(await crypto.subtle.exportKey("spki", key));
export const importPublic = b64 => crypto.subtle.importKey("spki", fromB64(b64), RSA, false, ["encrypt"]);
export const fingerprint = async b64 =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", fromB64(b64)))]
    .slice(0, 8).map(b => b.toString(16).padStart(2, "0")).join(":");

const gcm = (iv, name) => ({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(name), tagLength: 128 });
const aes = (raw, use) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, [use]);

export async function encryptFile(plain, name, publicKey) {
  const raw = crypto.getRandomValues(new Uint8Array(32));   // fresh AES-256 key per file
  const iv = crypto.getRandomValues(new Uint8Array(12));    // 96-bit nonce
  const data = await crypto.subtle.encrypt(gcm(iv, name), await aes(raw, "encrypt"), plain);
  const wrapped = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, raw);
  return { data, iv: toB64(iv), wrappedKey: toB64(wrapped) };
}

const unwrap = (wrappedKey, privateKey) =>
  crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, fromB64(wrappedKey));

export async function decryptFile(file, privateKey) {
  const key = await aes(await unwrap(file.wrapped_key, privateKey), "decrypt");
  return crypto.subtle.decrypt(gcm(fromB64(file.iv), file.name), key, fromB64(file.data));
}

// Sharing: open the AES key with my private key, lock it again with the recipient's public key.
export async function rewrapKey(wrappedKey, privateKey, recipientPublic) {
  const raw = await unwrap(wrappedKey, privateKey);
  return toB64(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublic, raw));
}
