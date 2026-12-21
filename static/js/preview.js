/* Interactive preview search, flagged-row highlighting, and keyboard helpers */

document.addEventListener("DOMContentLoaded", () => {
  const quickFilter = document.getElementById("dgPreviewInstantFilter");
  const tableRows = Array.from(document.querySelectorAll(".dg-preview-row"));
  const visibleCountEl = document.getElementById("dgVisibleRowCount");

  if (quickFilter && tableRows.length > 0) {
    quickFilter.addEventListener("input", () => {
      const term = quickFilter.value.trim().toLowerCase();
      let shown = 0;
      tableRows.forEach((row) => {
        const text = row.textContent?.toLowerCase() || "";
        const match = !term || text.includes(term);
        row.style.display = match ? "" : "none";
        if (match) shown += 1;
      });
      if (visibleCountEl) {
        visibleCountEl.textContent = String(shown);
      }
    });
  }
});


document.addEventListener("keydown", (event) => {
  if (event.key === "/" && !event.ctrlKey && !event.metaKey) {
    const active = document.activeElement?.tagName;
    if (active === "INPUT" || active === "TEXTAREA") return;
    const quickFilter = document.getElementById("dgPreviewInstantFilter");
    if (quickFilter) {
      event.preventDefault();
      quickFilter.focus();
      quickFilter.setAttribute("data-dg-preview-shortcut", "active");
    }
  }
});
