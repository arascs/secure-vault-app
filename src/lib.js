"use strict";
const { webcrypto } = require("crypto");
const { subtle } = webcrypto;

// --- Helpers cơ bản ---
function stringToBuffer(str) { return new TextEncoder().encode(str); }
function bufferToString(buf) { return new TextDecoder().decode(buf); }
function encodeBuffer(buf) { return Buffer.from(buf).toString("base64"); }
function decodeBuffer(str) { return new Uint8Array(Buffer.from(str, "base64")); }
function genRandomSalt(len = 16) { return webcrypto.getRandomValues(new Uint8Array(len)); }
function getRandomBytes(len) { return genRandomSalt(len); }

// --- 1. AES-GCM (Mã hóa dữ liệu kho) ---
async function encryptData(dataStr, key, iv) {
  const dataBuffer = stringToBuffer(dataStr);
  const encrypted = await subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    key,
    dataBuffer
  );
  return new Uint8Array(encrypted);
}

async function decryptData(cipherBuffer, key, iv) {
  const decrypted = await subtle.decrypt(
    { name: "AES-GCM", iv: iv },
    key,
    cipherBuffer
  );
  return bufferToString(decrypted);
}

async function computeChecksum(dataStr) {
  const hash = await subtle.digest("SHA-256", stringToBuffer(dataStr));
  return encodeBuffer(hash);
}

// --- 2. Identity Keys (ECDSA & ECDH) ---

// Tạo khóa Ký (Signing - Identity Key)
async function generateSigningKeyPair() {
  return await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]
  );
}

// Tạo khóa Mã hóa (Encryption - Identity Key)
async function generateEncryptionKeyPair() {
  return await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
}

// Ký dữ liệu
async function signWithECDSA(privateKey, dataStr) {
  const sig = await subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    privateKey,
    stringToBuffer(dataStr)
  );
  return encodeBuffer(sig);
}

// Xác thực chữ ký
async function verifyWithECDSA(publicKeyRaw, dataStr, signatureBase64) {
  const publicKey = await subtle.importKey(
    "raw", publicKeyRaw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
  );
  
  return await subtle.verify(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    publicKey,
    decodeBuffer(signatureBase64),
    stringToBuffer(dataStr)
  );
}

// --- 3. Secure Key Transport (Sign-then-Encrypt) ---
// Dùng để gửi Master Key an toàn

async function encryptAndSignKey(masterKeyBytes, senderSigningPrivateKey, receiverEncryptionPublicKeyRaw) {
    // A. KÝ (SIGN): Đảm bảo người gửi là chính chủ
    const signature = await subtle.sign(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        senderSigningPrivateKey,
        masterKeyBytes
    );

    // Đóng gói: [SigLen(2)][Signature][MasterKey]
    const sigLen = signature.byteLength;
    const payload = new Uint8Array(2 + sigLen + masterKeyBytes.byteLength);
    payload.set(new Uint8Array(new Uint16Array([sigLen]).buffer), 0);
    payload.set(new Uint8Array(signature), 2);
    payload.set(masterKeyBytes, 2 + sigLen);

    // B. MÃ HÓA (ENCRYPT): Đảm bảo chỉ người nhận đọc được (ECIES)
    
    // 1. Sinh khóa Ephemeral cho lần gửi này
    const ephemKeyPair = await generateEncryptionKeyPair(); 
    
    // 2. ECDH: Derive Shared Secret
    const receiverPub = await subtle.importKey(
        "raw", receiverEncryptionPublicKeyRaw, 
        { name: "ECDH", namedCurve: "P-256" }, false, []
    );
    const sharedSecret = await subtle.deriveBits(
        { name: "ECDH", public: receiverPub }, ephemKeyPair.privateKey, 256
    );

    // 3. Encrypt Payload bằng Shared Secret (AES-GCM)
    const aesKey = await subtle.importKey("raw", sharedSecret, "AES-GCM", false, ["encrypt"]);
    const iv = genRandomSalt(12);
    const ciphertext = await subtle.encrypt({ name: "AES-GCM", iv: iv }, aesKey, payload);

    return {
        ephemPub: new Uint8Array(await subtle.exportKey("raw", ephemKeyPair.publicKey)),
        iv: iv,
        ciphertext: new Uint8Array(ciphertext)
    };
}

async function decryptAndVerifyKey(packageData, receiverEncryptionPrivateKey, senderSigningPublicKeyRaw) {
    const { ephemPub, iv, ciphertext } = packageData;

    // A. GIẢI MÃ (DECRYPT)
    const senderEphemPub = await subtle.importKey(
        "raw", ephemPub, { name: "ECDH", namedCurve: "P-256" }, false, []
    );
    const sharedSecret = await subtle.deriveBits(
        { name: "ECDH", public: senderEphemPub }, receiverEncryptionPrivateKey, 256
    );

    const aesKey = await subtle.importKey("raw", sharedSecret, "AES-GCM", false, ["decrypt"]);
    
    let plaintext;
    try {
        plaintext = await subtle.decrypt({ name: "AES-GCM", iv: iv }, aesKey, ciphertext);
    } catch (e) {
        throw new Error("Decryption failed. Invalid Private Key or corrupted data.");
    }
    
    // B. TÁCH DỮ LIỆU & VERIFY
    const plaintextBytes = new Uint8Array(plaintext);
    const sigLen = new Uint16Array(plaintextBytes.slice(0, 2).buffer)[0];
    
    const signature = plaintextBytes.slice(2, 2 + sigLen);
    const masterKey = plaintextBytes.slice(2 + sigLen);

    // Xác thực chữ ký trên chính Master Key nhận được
    const senderSignPub = await subtle.importKey(
        "raw", senderSigningPublicKeyRaw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
    );

    const isValid = await subtle.verify(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        senderSignPub,
        signature,
        masterKey
    );
    
    if (!isValid) throw new Error("Invalid Signature! The Master Key integrity check failed.");

    return masterKey;
}

module.exports = {
  subtle,
  stringToBuffer, bufferToString, encodeBuffer, decodeBuffer,
  getRandomBytes,
  encryptData, decryptData, computeChecksum,
  generateSigningKeyPair, generateEncryptionKeyPair,
  signWithECDSA, verifyWithECDSA,
  encryptAndSignKey, decryptAndVerifyKey
};
