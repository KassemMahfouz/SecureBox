import test from "node:test";
import assert from "node:assert";
import * as C from "../static/crypto.js";

const text = new TextEncoder().encode("top secret");
const alice = await C.newKeyPair(), bob = await C.newKeyPair();
const enc = await C.encryptFile(text, "a.txt", alice.publicKey);
const file = { name: "a.txt", iv: enc.iv, wrapped_key: enc.wrappedKey, data: C.toB64(enc.data) };
const flip = s => { const b = C.fromB64(s); b[0] ^= 1; return C.toB64(b); };

test("encrypt then decrypt returns the original", async () => {
  assert.deepStrictEqual(new Uint8Array(await C.decryptFile(file, alice.privateKey)), text);
});
for (const field of ["data", "iv", "wrapped_key"]) {
  test(`modified ${field} is rejected`, () =>
    assert.rejects(C.decryptFile({ ...file, [field]: flip(file[field]) }, alice.privateKey)));
}
test("renamed file is rejected", () => assert.rejects(C.decryptFile({ ...file, name: "b.txt" }, alice.privateKey)));
test("wrong private key is rejected", () => assert.rejects(C.decryptFile(file, bob.privateKey)));
test("recipient can open a shared file", async () => {
  const wrapped_key = await C.rewrapKey(file.wrapped_key, alice.privateKey, bob.publicKey);
  assert.deepStrictEqual(new Uint8Array(await C.decryptFile({ ...file, wrapped_key }, bob.privateKey)), text);
});
