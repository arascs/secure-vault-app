"use strict";
const express = require("express");
const bodyParser = require("body-parser");
const crypto = require("crypto");
const { verifyWithECDSA } = require("./lib");

const app = express();

app.use((req, res, next) => {
    res.header("Access-Control-Allow-Origin", "*");
    res.header("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, x-username, x-signature");
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

app.use(bodyParser.json());

// In-memory Database (Sẽ bị reset khi tắt server)
const users = {};   
const vaults = {};  
const messages = {}; 

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return { salt, hash };
}

function verifyPassword(password, salt, originalHash) {
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return hash === originalHash;
}

const verifySig = async (req, res, next) => {
  const username = req.headers["x-username"];
  const signature = req.headers["x-signature"];
  
  if (!username || !users[username]) return res.status(401).send("User not found");
  
  try {
    const dataToVerify = JSON.stringify(req.body);
    const pubKeyRaw = users[username].signPubRaw;
    const isValid = await verifyWithECDSA(pubKeyRaw, dataToVerify, signature);
    if (!isValid) return res.status(403).send("Invalid Signature");
    req.user = username;
    next();
  } catch (e) {
    console.error(e);
    res.status(500).send("Auth Error");
  }
};

// --- API ENDPOINTS ---

app.post("/register", (req, res) => {
  const { username, password, signPub, encPub } = req.body;
  if (users[username]) return res.status(400).send("Username already exists");
  const { salt, hash } = hashPassword(password);
  users[username] = {
      passwordHash: hash, salt: salt,
      signPub: signPub, encPub: encPub,
      signPubRaw: new Uint8Array(Buffer.from(signPub, "base64"))
  };
  messages[username] = [];
  console.log(`User registered: ${username}`);
  res.send({ success: true });
});

app.post("/login", (req, res) => {
    const { username, password } = req.body;
    const user = users[username];
    if (!user) return res.status(401).send("User not found");
    const isValid = verifyPassword(password, user.salt, user.passwordHash);
    if (!isValid) return res.status(401).send("Wrong password");
    res.send({ success: true });
});

app.get("/users/:name/keys", (req, res) => {
    const u = users[req.params.name];
    if (!u) return res.status(404).send("User not found");
    res.send({ signPub: u.signPub, encPub: u.encPub });
});

app.post("/vaults", verifySig, (req, res) => {
  const { vaultId, blob, checksum } = req.body;
  const username = req.user;
  if (!vaults[vaultId]) {
    vaults[vaultId] = { owner: username, readers: [], data: { blob, checksum } };
  } else {
    if (vaults[vaultId].owner !== username) return res.status(403).send("Only owner can write.");
    vaults[vaultId].data = { blob, checksum };
  }
  res.send({ success: true });
});

app.post("/vaults/:id/share", verifySig, (req, res) => {
  const { targetUser } = req.body;
  const vaultId = req.params.id;
  const username = req.user;
  const vault = vaults[vaultId];
  if (!vault) return res.status(404).send("Vault not found");
  if (vault.owner !== username) return res.status(403).send("Permission Denied");
  if (!vault.readers.includes(targetUser) && targetUser !== vault.owner) {
    vault.readers.push(targetUser);
  }
  res.send({ success: true });
});

// --- QUAN TRỌNG: API Lấy Metadata (Fix lỗi 404 của bạn) ---
app.get("/vaults/:id/meta", (req, res) => {
  console.log("DEBUG: Hit /meta endpoint for ID:", req.params.id);
    const vaultId = req.params.id;
    const vault = vaults[vaultId];
    console.log("DEBUG: Vault found?", !!vault); 
    if (!vault) return res.status(404).send("Vault not found");
    // Chỉ trả về danh sách, không trả về dữ liệu mã hóa
    res.send({ owner: vault.owner, readers: vault.readers });
});

// --- QUAN TRỌNG: API Rotate Key / Revoke ---
app.post("/vaults/:id/rotate", verifySig, (req, res) => {
    const { blob, checksum, newReaders } = req.body; 
    const vaultId = req.params.id;
    const username = req.user;
    
    const vault = vaults[vaultId];
    if (!vault) return res.status(404).send("Vault not found");
    if (vault.owner !== username) return res.status(403).send("Only owner can revoke/rotate keys.");

    // Cập nhật dữ liệu mới (được mã hóa bởi Key mới)
    vault.data = { blob, checksum };
    // Cập nhật danh sách readers mới
    vault.readers = newReaders;

    console.log(`[Vault ${vaultId}] Key rotated by ${username}. New readers: ${JSON.stringify(newReaders)}`);
    res.send({ success: true });
});

app.get("/vaults/:id", (req, res) => {
  const username = req.headers["x-username"];
  const vaultId = req.params.id;
  const vault = vaults[vaultId];
  if (!vault) return res.status(404).send("Vault not found");
  const hasAccess = (vault.owner === username) || vault.readers.includes(username);
  if (!hasAccess) return res.status(403).send("Access Denied");
  res.send(vault.data);
});

app.post("/messages", verifySig, (req, res) => {
    const { recipient, message } = req.body;
    if (!users[recipient]) return res.status(404).send("Recipient not found");
    if (!messages[recipient]) messages[recipient] = [];
    messages[recipient].push(message);
    res.send({ success: true });
});

app.get("/messages", (req, res) => {
    const username = req.headers["x-username"];
    if (!username || !users[username]) return res.status(401).send("Auth Failed");
    const myMessages = messages[username] || [];
    messages[username] = [];
    res.send(myMessages);
});

const PORT = 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));