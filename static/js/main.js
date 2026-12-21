/* Global UI interactions for DataGuard */

document.addEventListener("DOMContentLoaded", () => {
  // Auto-dismiss non-blocking success notifications after 5 seconds
  const autoAlerts = document.querySelectorAll('.dg-alert[data-autohide="true"]');
  autoAlerts.forEach((alertEl) => {
    window.setTimeout(() => {
      alertEl.style.transition = "opacity 0.25s ease";
      alertEl.style.opacity = "0";
      window.setTimeout(() => alertEl.remove(), 260);
    }, 5000);
  });

  // Confirm destructive actions declaratively via data-confirm
  document.querySelectorAll("[data-confirm]").forEach((el) => {
    el.addEventListener("click", (event) => {
      const msg = el.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });
});
