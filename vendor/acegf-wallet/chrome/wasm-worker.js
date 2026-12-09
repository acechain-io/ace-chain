let wasm = null;

async function loadWasm() {
    const jsUrl = chrome.runtime.getURL("pkg/acegf.js");
    const wasmUrl = chrome.runtime.getURL("pkg/acegf_bg.wasm");

    const glue = await import(jsUrl);
    const wasmBytes = await fetch(wasmUrl).then(r => r.arrayBuffer());

    // Now allowed because it's in Worker context
    glue.initSync(wasmBytes);

    wasm = glue;

    console.log("WASM Loaded in Worker");
}

loadWasm();

// Handle requests from the extension popup
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!wasm) {
        sendResponse({ error: "WASM not ready" });
        return;
    }

    try {
        if (msg.type === "generate") {
            const result = wasm.acegf_generate_wasm(msg.passphrase);
            sendResponse({ result });
        }

        if (msg.type === "restore") {
            const result = wasm.acegf_restore_wasm(msg.mnemonic, msg.passphrase);
            sendResponse({ result });
        }
    } catch (err) {
        sendResponse({ error: "" + err });
    }

    return true; // async response
});
