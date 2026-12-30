import * as C from "./crypto.js";

const $ = id => document.getElementById(id);
let me = null, myPublic = null;

const say = (text, bad) => { $("msg").textContent = text; $("msg").className = bad ? "bad" : ""; };

async function api(url, options = {}) {
  if (options.json) {
    Object.assign(options, { method: "POST", body: JSON.stringify(options.json), headers: { "Content-Type": "application/json" } });
  }
  const res = await fetch(url, options);
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || "Request failed.");
  return out;
}

// Private keys live in this browser's IndexedDB and are never sent anywhere.
function keyStore(mode, action) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("securebox", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction("keys", mode);
      const req = action(tx.objectStore("keys"));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
    };
  });
}
async function privateKey() {
  const saved = await keyStore("readonly", s => s.get(me));
  // The stored public key must match the server's, so a stale key is detected.
  if (!saved || saved.publicKey !== myPublic) throw new Error("Your private key is not in this browser. Use the browser you registered in.");
  return saved.privateKey;
}

const run = fn => async event => {
  event?.preventDefault();
  try { await fn(); } catch (e) { say(e.name === "OperationError" ? "Decryption failed: the file or its key was changed, or the private key is wrong." : e.message, true); }
};

const credentials = () => ({ username: $("username").value.trim(), password: $("password").value });

$("register").onclick = run(async () => {
  say("Creating your RSA-3072 key pair...");
  const pair = await C.newKeyPair();
  const publicKey = await C.exportPublic(pair.publicKey);
  const c = credentials();
  await api("/api/register", { json: { ...c, public_key: publicKey } });
  await keyStore("readwrite", s => s.put({ privateKey: pair.privateKey, publicKey }, c.username));
  say("Account created. You can log in now.");
});

$("login").onsubmit = run(async () => {
  const c = credentials();
  myPublic = (await api("/api/login", { json: c })).public_key;
  me = c.username;
  $("password").value = "";
  $("login").hidden = true;
  $("box").hidden = false;
  $("who").textContent = `${me}, key fingerprint ${await C.fingerprint(myPublic)}`;
  say("");
  await refresh();
});

$("logout").onclick = run(async () => { await api("/api/logout", { method: "POST" }); location.reload(); });

$("upload").onsubmit = run(async () => {
  const file = $("file").files[0];
  if (!file) throw new Error("Choose a file first.");
  if (file.size > 10 * 1024 * 1024) throw new Error("The limit is 10 MB.");
  await privateKey(); // do not upload something this browser could never open
  const enc = await C.encryptFile(await file.arrayBuffer(), file.name, await C.importPublic(myPublic));
  const form = new FormData();
  form.append("name", file.name);
  form.append("iv", enc.iv);
  form.append("wrapped_key", enc.wrappedKey);
  form.append("data", new Blob([enc.data]), "encrypted.bin");
  await api("/api/files", { method: "POST", body: form });
  say(`Encrypted and uploaded ${file.name}.`);
  $("upload").reset();
  await refresh();
});

async function download(id) {
  const f = await api(`/api/files/${id}`);
  const plain = await C.decryptFile(f, await privateKey());
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([plain]));
  a.download = f.name;
  a.click();
  URL.revokeObjectURL(a.href);
  say(`Verified and decrypted ${f.name}.`);
}

async function share(id) {
  const username = prompt("Share with which username?")?.trim();
  if (!username) return;
  const { public_key } = await api(`/api/users/${encodeURIComponent(username)}/key`);
  if (!confirm(`${username}'s key fingerprint is ${await C.fingerprint(public_key)}\nCheck it with them. Share?`)) return;
  const f = await api(`/api/files/${id}`);
  const wrapped = await C.rewrapKey(f.wrapped_key, await privateKey(), await C.importPublic(public_key));
  await api(`/api/files/${id}/share`, { json: { username, wrapped_key: wrapped } });
  say(`Shared with ${username}.`);
}

async function refresh() {
  const files = await api("/api/files");
  $("files").replaceChildren(...files.map(f => {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = f.owner === me ? f.name : `${f.name} (from ${f.owner})`; // textContent prevents XSS
    li.append(label);
    const button = (text, fn) => {
      const b = document.createElement("button");
      b.textContent = text;
      b.onclick = run(() => fn(f.id));
      li.append(b);
    };
    button("Download", download);
    if (f.owner === me) button("Share", share);
    return li;
  }));
  if (!files.length) $("files").textContent = "No files yet. Upload one above.";
}
