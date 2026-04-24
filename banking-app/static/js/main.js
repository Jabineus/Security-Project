/* VaultBank – frontend helpers */

document.addEventListener('DOMContentLoaded', () => {

  // ── Auto-dismiss flash messages after 5 s ───────────────────
  document.querySelectorAll('.alert').forEach(el => {
    setTimeout(() => {
      el.style.transition = 'opacity .4s';
      el.style.opacity = '0';
      setTimeout(() => el.remove(), 400);
    }, 5000);
  });

  // ── Clickable user rows (transfer page) ─────────────────────
  // Clicking a row in the "All Users" table fills the recipient field.
  document.querySelectorAll('.user-row[data-username]').forEach(row => {
    row.addEventListener('click', () => {
      const receiverInput = document.getElementById('receiver');
      if (receiverInput) {
        receiverInput.value = row.dataset.username;
        receiverInput.focus();
      }
    });
  });

  // ── Amount formatting ────────────────────────────────────────
  const amountInput = document.getElementById('amount');
  if (amountInput) {
    amountInput.addEventListener('blur', () => {
      const v = parseFloat(amountInput.value);
      if (!isNaN(v)) amountInput.value = v.toFixed(2);
    });
  }

  // ── CSRF token helper for fetch() calls ─────────────────────
  // In SECURE_MODE the meta tag is present; in insecure mode it is absent.
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  window.csrfToken = csrfMeta ? csrfMeta.content : null;
});
