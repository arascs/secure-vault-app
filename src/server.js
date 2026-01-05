"use strict";
const express = require("express");
const bodyParser = require("body-parser");
const crypto = require("crypto"); // Dùng để hash password server-side
const { verifyWithECDSA } = require("./lib");

const app = express();

// --- 1. CORS CONFIGURATION ---
app.use((req, res, next) => {
    res.header("Access-Control-Allow-Origin", "*");
    res.header("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, x-username, x-signature");
    if (req.method === 'OPTIONS') {
        return res.sendStatus(200);
    }
    next();
});

app.use(bodyParser.json());

// --- 2. DATABASE ---
const users = {};   // { username: { passwordHash, salt, signPub, encPub, signPubRaw } }
const vaults = {};  
const messages = {}; 

// --- HELPER: PASSWORD HASHING ---
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return { salt, hash };
}

function verifyPassword(password, salt, originalHash) {
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return hash === originalHash;
}

// --- 3. MIDDLEWARE VERIFY SIGNATURE ---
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

// --- 4. API ENDPOINTS ---

// ĐĂNG KÝ (Mới: Nhận thêm password)
app.post("/register", (req, res) => {
  const { username, password, signPub, encPub } = req.body;

  if (users[username]) {
      return res.status(400).send("Username already exists");
  }

  // Hash password
  const { salt, hash } = hashPassword(password);

  users[username] = {
      passwordHash: hash,
      salt: salt,
      signPub: signPub,
      encPub: encPub,
      signPubRaw: new Uint8Array(Buffer.from(signPub, "base64"))
  };
  messages[username] = [];
  
  console.log(`[Auth] Registered: ${username}`);
  res.send({ success: true });
});

// ĐĂNG NHẬP (Mới)
app.post("/login", (req, res) => {
    const { username, password } = req.body;
    const user = users[username];

    if (!user) return res.status(401).send("User not found");

    const isValid = verifyPassword(password, user.salt, user.passwordHash);
    if (!isValid) return res.status(401).send("Wrong password");

    console.log(`[Auth] Login success: ${username}`);
    res.send({ success: true });
});

// Lấy Public Key
app.get("/users/:name/keys", (req, res) => {
    const u = users[req.params.name];
    if (!u) return res.status(404).send("User not found");
    res.send({ signPub: u.signPub, encPub: u.encPub });
});

// Tạo/Update Vault
app.post("/vaults", verifySig, (req, res) => {
  const { vaultId, blob, checksum } = req.body;
  const username = req.user;

  if (!vaults[vaultId]) {
    vaults[vaultId] = { owner: username, readers: [], data: { blob, checksum } };
  } else {
    if (vaults[vaultId].owner !== username) {
      return res.status(403).send("Permission Denied: Only owner can write.");
    }
    vaults[vaultId].data = { blob, checksum };
  }
  res.send({ success: true });
});

// Share Vault
app.post("/vaults/:id/share", verifySig, (req, res) => {
  const { targetUser } = req.body;
  const vaultId = req.params.id;
  const username = req.user;

  const vault = vaults[vaultId];
  if (!vault) return res.status(404).send("Vault not found");
  if (vault.owner !== username) return res.status(403).send("Permission Denied: Only owner can share.");

  if (!vault.readers.includes(targetUser) && targetUser !== vault.owner) {
    vault.readers.push(targetUser);
  }
  res.send({ success: true });
});

// Get Vault
app.get("/vaults/:id", (req, res) => {
  const username = req.headers["x-username"];
  const vaultId = req.params.id;
  const vault = vaults[vaultId];

  if (!vault) return res.status(404).send("Vault not found");

  const hasAccess = (vault.owner === username) || vault.readers.includes(username);
  if (!hasAccess) return res.status(403).send("Access Denied");

  res.send(vault.data);
});

// --- MESSAGING ---
app.post("/messages", verifySig, (req, res) => {
    const { recipient, message } = req.body;
    if (!users[recipient]) return res.status(404).send("Recipient not found");
    if (!messages[recipient]) messages[recipient] = [];
    messages[recipient].push(message);
    res.send({ success: true });
});

app.get("/messages", (req, res) => {
    const username = req.headers["x-username"];
    // Để bảo mật hơn, nên yêu cầu verifySig cho cả GET messages, 
    // nhưng ở đây ta demo đơn giản tin tưởng header sau khi đã login.
    if (!username || !users[username]) return res.status(401).send("Auth Failed");
    const myMessages = messages[username] || [];
    messages[username] = [];
    res.send(myMessages);
});

const PORT = 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));