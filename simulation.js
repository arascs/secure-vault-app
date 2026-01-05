"use strict";
const app = require("./src/server");
const { SecureClient } = require("./src/client");

// Start Server thủ công
const PORT = 3000;
const server = app.listen(PORT, () => console.log(`\n--- Server started on port ${PORT} ---\n`));

(async () => {
    try {
        // 1. Khởi tạo 2 Clients
        const alice = new SecureClient("alice");
        const bob = new SecureClient("bob");
        
        await alice.init();
        await bob.init();
        console.log(">>> Alice and Bob initialized and registered keys.");

        const VAULT_ID = "v-secret-123";

        // 2. Alice tạo kho
        console.log("\n[Step 1] Alice creates Vault and adds password.");
        await alice.createVault(VAULT_ID);
        await alice.addPassword(VAULT_ID, "facebook.com", "alice_fb_pass");

        // 3. Alice chia sẻ cho Bob
        console.log("\n[Step 2] Alice shares Vault with Bob.");
        // Gói tin này chứa Master Key đã mã hóa + ký
        const secureMsg = await alice.shareVault(VAULT_ID, "bob");
        
        // Mô phỏng việc Bob nhận tin nhắn
        await bob.receiveSharedKey(secureMsg);

        // 4. Bob đọc kho
        console.log("\n[Step 3] Bob reads password from Vault.");
        const passBob = await bob.getPassword(VAULT_ID, "facebook.com");
        console.log(`   -> Bob retrieved: ${passBob}`);

        // 5. Alice cập nhật kho
        console.log("\n[Step 4] Alice updates Vault (adds google.com).");
        await alice.addPassword(VAULT_ID, "google.com", "alice_gg_pass");

        // 6. Bob đọc lại bản cập nhật
        console.log("\n[Step 5] Bob reads new password.");
        const passBob2 = await bob.getPassword(VAULT_ID, "google.com");
        console.log(`   -> Bob retrieved: ${passBob2}`);

        // 7. Bob cố tình ghi đè (Test Security)
        console.log("\n[Step 6] Bob tries to overwrite Vault (Should Fail).");
        try {
            await bob.addPassword(VAULT_ID, "facebook.com", "hacked_by_bob");
        } catch (e) {
            console.log(`   -> Blocked by Server: ${e.message}`);
        }

    } catch (err) {
        console.error("Simulation Error:", err);
    } finally {
        server.close();
        console.log("\n--- Simulation Finished ---");
    }
})();
