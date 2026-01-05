"use strict";
const { Keychain } = require("./keychain");
const { 
  encryptAndSignKey, decryptAndVerifyKey,
  generateSigningKeyPair, generateEncryptionKeyPair,
  encodeBuffer, decodeBuffer, getRandomBytes, subtle, signWithECDSA
} = require("./lib");
const fetch = require("node-fetch");

const SERVER_URL = "http://localhost:3000";

class SecureClient {
  constructor(username) {
    this.username = username;
    this.signingKey = null;     // KeyPair (ECDSA)
    this.encryptionKey = null;  // KeyPair (ECDH)
    
    this.vaults = {}; // { vaultId: { masterKey: Uint8Array, keychain: KeychainObj } }
    this.trustedUserKeys = {}; // Cache public keys của người khác
  }

  async init() {
    this.signingKey = await generateSigningKeyPair();
    this.encryptionKey = await generateEncryptionKeyPair();

    const signPubRaw = await subtle.exportKey("raw", this.signingKey.publicKey);
    const encPubRaw = await subtle.exportKey("raw", this.encryptionKey.publicKey);

    await fetch(`${SERVER_URL}/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ 
        username: this.username, 
        signPub: encodeBuffer(signPubRaw),
        encPub: encodeBuffer(encPubRaw)
      })
    });
  }

  async apiCall(method, path, body = {}) {
    const bodyStr = JSON.stringify(body);
    const signature = await signWithECDSA(this.signingKey.privateKey, bodyStr);
    
    const res = await fetch(`${SERVER_URL}${path}`, {
      method: method,
      headers: {
        "Content-Type": "application/json",
        "x-username": this.username,
        "x-signature": signature
      },
      body: method === "GET" ? undefined : bodyStr
    });
    
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  async getUserKeys(targetUser) {
    if (this.trustedUserKeys[targetUser]) return this.trustedUserKeys[targetUser];
    const res = await fetch(`${SERVER_URL}/users/${targetUser}/keys`);
    if (!res.ok) throw new Error("User key not found");
    const keys = await res.json();
    this.trustedUserKeys[targetUser] = {
      signPub: decodeBuffer(keys.signPub),
      encPub: decodeBuffer(keys.encPub)
    };
    return this.trustedUserKeys[targetUser];
  }

  // --- VAULT OPERATIONS ---

  async createVault(vaultId) {
    const masterKey = getRandomBytes(32);
    const keychain = await Keychain.initFromKey(masterKey);
    this.vaults[vaultId] = { masterKey, keychain };
    await this.syncVault(vaultId);
  }

  async syncVault(vaultId) {
    const { keychain } = this.vaults[vaultId];
    const [repr, checksum] = await keychain.dump();
    await this.apiCall("POST", "/vaults", { vaultId, blob: repr, checksum });
  }

  async addPassword(vaultId, domain, password) {
    // Đảm bảo đã load data mới nhất trước khi ghi
    if (!this.vaults[vaultId] || !this.vaults[vaultId].keychain) {
        await this.loadVault(vaultId);
    }
    await this.vaults[vaultId].keychain.set(domain, password);
    await this.syncVault(vaultId);
  }

  async getPassword(vaultId, domain) {
    // 1. Nếu chưa có kho trong RAM, tải về
    if (!this.vaults[vaultId] || !this.vaults[vaultId].keychain) {
        await this.loadVault(vaultId);
    }
    
    // 2. Tìm trong cache
    let val = await this.vaults[vaultId].keychain.get(domain);

    // 3. FIX: Nếu không thấy, có thể cache bị cũ -> Tự động đồng bộ lại từ Server
    if (val === null) {
        // console.log(`[${this.username}] Cache miss for ${domain}. Syncing...`);
        await this.loadVault(vaultId);
        val = await this.vaults[vaultId].keychain.get(domain);
    }
    
    return val;
  }

  async loadVault(vaultId) {
    const res = await fetch(`${SERVER_URL}/vaults/${vaultId}`, {
        headers: { "x-username": this.username }
    });
    if(!res.ok) throw new Error(`Cannot fetch vault: ${res.statusText}`);
    const data = await res.json();

    if (!this.vaults[vaultId] || !this.vaults[vaultId].masterKey) {
        throw new Error("Missing Master Key for this vault!");
    }

    const keychain = await Keychain.loadWithKey(
      this.vaults[vaultId].masterKey,
      data.blob,
      data.checksum
    );
    this.vaults[vaultId].keychain = keychain;
  }

  // --- SHARING OPERATIONS ---

  async shareVault(vaultId, targetUsername) {
    const { masterKey } = this.vaults[vaultId];
    const targetKeys = await this.getUserKeys(targetUsername);

    const securedPackage = await encryptAndSignKey(
        masterKey,
        this.signingKey.privateKey,
        targetKeys.encPub
    );

    await this.apiCall("POST", `/vaults/${vaultId}/share`, { targetUser: targetUsername });

    return {
        type: "SECURE_KEY_MSG",
        vaultId: vaultId,
        sender: this.username,
        ephemPub: encodeBuffer(securedPackage.ephemPub),
        iv: encodeBuffer(securedPackage.iv),
        ciphertext: encodeBuffer(securedPackage.ciphertext)
    };
  }

  async receiveSharedKey(msg) {
    if (msg.type !== "SECURE_KEY_MSG") return;
    const senderKeys = await this.getUserKeys(msg.sender);

    const masterKey = await decryptAndVerifyKey(
        {
            ephemPub: decodeBuffer(msg.ephemPub),
            iv: decodeBuffer(msg.iv),
            ciphertext: decodeBuffer(msg.ciphertext)
        },
        this.encryptionKey.privateKey,
        senderKeys.signPub
    );

    console.log(`[${this.username}] Verified signature from ${msg.sender}. Accepted Key for ${msg.vaultId}.`);
    this.vaults[msg.vaultId] = { masterKey, keychain: null };
  }
}

module.exports = { SecureClient };