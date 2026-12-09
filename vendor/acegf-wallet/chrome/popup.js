import init, { acegf_generate_wasm, acegf_restore_wasm } from './pkg/acegf.js';

document.addEventListener('DOMContentLoaded', function() {
  const mnemonicInput = document.getElementById('mnemonic');
  const passphraseInput = document.getElementById('passphrase');
  const restoreBtn = document.getElementById('restoreBtn');
  const generateBtn = document.getElementById('generateBtn');
  const errorMessage = document.getElementById('errorMessage');
  const resultContainer = document.getElementById('resultContainer');
  const resultMessage = document.getElementById('resultMessage');

  function clearError() {
    errorMessage.textContent = '';
  }

  function showError(message) {
    errorMessage.textContent = message;
    resultContainer.classList.add('hidden');
  }
  function showResult(message) {
    resultMessage.textContent = message;
    resultContainer.classList.remove('hidden');
    clearError();
  }

  function validateForm(isRestore) {
    const mnemonic = mnemonicInput.value.trim();
    const passphrase = passphraseInput.value.trim();

    if (!passphrase) {
      showError('Error：passphrase can not be empty');
      return false;
    }

    if (isRestore && !mnemonic) {
      showError('Error：Mnomenic can not be empty when restoring a wallet');
      return false;
    }

    return true;
  }
// ============== RESTORE WALLET ==============
  restoreBtn.addEventListener('click', function() {
    if (!validateForm(true)) return;

    const mnemonic = mnemonicInput.value.trim();
    const passphrase = passphraseInput.value;

    try {
      const wallet = acegf_restore_wasm(mnemonic, passphrase);

      showResult(`✓ Restore Success\nx25519: ${wallet.x25519}`);
    } catch (err) {
      showError("Restore failed: " + err);
    }
  });

  // ============== GENERATE WALLET ==============
  generateBtn.addEventListener('click', function() {
    if (!validateForm(false)) return;

    const passphrase = passphraseInput.value;

    try {
       const wallet = acegf_generate_wasm(passphrase);

      mnemonicInput.value = wallet.mnemonic;

      showResult(`✓ Generated\nMnemonic: ${wallet.mnemonic.split(/\s+/).length} words`);
    } catch (err) {
      showError("Generate failed: " + err);
    }
  });

  mnemonicInput.addEventListener('input', clearError);
  passphraseInput.addEventListener('input', clearError);
});