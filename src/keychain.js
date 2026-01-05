"use strict";
const {
  stringToBuffer, decodeBuffer, encodeBuffer,
  getRandomBytes, encryptData, decryptData, computeChecksum, subtle
} = require("./lib");

class Keychain {
  constructor(aesKey, salt, kvsIv, kvs) {
    this.data = {
      salt: encodeBuffer(salt),
      kvsIv: encodeBuffer(kvsIv),
    };
    this.secrets = {
      aesKey: aesKey,
      kvs: kvs || {},
    };
  }

  // Khởi tạo kho mới từ Master Key ngẫu nhiên
  static async initFromKey(masterKeyBytes) {
    const aesKey = await subtle.importKey("raw", masterKeyBytes, "AES-GCM", false, ["encrypt", "decrypt"]);
    const salt = getRandomBytes(16);
    const kvsIv = getRandomBytes(12);
    return new Keychain(aesKey, salt, kvsIv, {});
  }

  // Tải kho từ dữ liệu mã hóa bằng Master Key
  static async loadWithKey(masterKeyBytes, repr, trustedDataCheck) {
    let parsedRepr;
    try { parsedRepr = JSON.parse(repr); } catch (e) { throw new Error("Invalid repr JSON"); }

    const { salt: encSalt, kvsIv: encKvsIv, kvsCipher: encKvsCipher } = parsedRepr;
    const salt = decodeBuffer(encSalt);
    const kvsIv = decodeBuffer(encKvsIv);
    const kvsCipher = decodeBuffer(encKvsCipher);

    const aesKey = await subtle.importKey("raw", masterKeyBytes, "AES-GCM", false, ["encrypt", "decrypt"]);

    if (trustedDataCheck) {
      const computed = await computeChecksum(repr);
      if (computed !== trustedDataCheck) throw new Error("Integrity check failed");
    }

    let kvs;
    try {
      const jsonStr = await decryptData(kvsCipher, aesKey, kvsIv);
      kvs = JSON.parse(jsonStr);
    } catch (e) {
      throw new Error("Decryption failed or corrupted data");
    }

    return new Keychain(aesKey, salt, kvsIv, kvs);
  }

  async dump() {
    const kvsJson = JSON.stringify(this.secrets.kvs);
    const kvsIv = decodeBuffer(this.data.kvsIv);
    const kvsCipher = await encryptData(kvsJson, this.secrets.aesKey, kvsIv);
    
    // Tạo placeholder để lộ keys (domain names) nhưng giấu values
    const kvs_placeholder = {};
    for (const key in this.secrets.kvs) {
      kvs_placeholder[encodeBuffer(stringToBuffer(key))] = true;
    }

    const reprObj = {
      salt: this.data.salt,
      kvsIv: this.data.kvsIv,
      kvs: kvs_placeholder,
      kvsCipher: encodeBuffer(kvsCipher),
    };

    const repr = JSON.stringify(reprObj);
    const checksum = await computeChecksum(repr);
    return [repr, checksum];
  }

  async set(name, value) { this.secrets.kvs[name] = value; }
  async get(name) { return this.secrets.kvs[name] || null; }
  async remove(name) { delete this.secrets.kvs[name]; }
}

module.exports = { Keychain };
