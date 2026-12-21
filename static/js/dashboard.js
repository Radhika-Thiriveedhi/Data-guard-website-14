/* Pure SVG/Canvas Dashboard visualizers — offline & zero-blue palette */

document.addEventListener("DOMContentLoaded", () => {
  const chartContainer = document.getElementById("dgCategoryChart");
  if (!chartContainer) return;

  const rawData = chartContainer.dataset.categories;
  if (!rawData) return;

  let categories;
  try {
    categories = JSON.parse(rawData);
  } catch (_err) {
    return;
  }

  const series = [
    { key: "email", label: "Emails", value: categories.email || 0, color: "#1D4D3C" },
    { key: "phone", label: "Phones", value: categories.phone || 0, color: "#B85D19" },
    { key: "id", label: "IDs & Tokens", value: categories.id || 0, color: "#9B2C2C" },
    { key: "keyword", label: "Keywords", value: categories.keyword || 0, color: "#6E5A38" },
    { key: "custom", label: "Custom Rules", value: categories.custom || 0, color: "#2E6B4F" },
  ];

  const maxVal = Math.max(1, ...series.map((s) => s.value));
  const total = series.reduce((acc, s) => acc + s.value, 0);

  if (total === 0) {
    chartContainer.innerHTML =
      '<div class="text-center py-4 text-muted small">Run your first file scan to populate category breakdown charts.</div>';
    return;
  }

  const rowsHtml = series
    .map((item) => {
      const pct = Math.round((item.value / maxVal) * 100);
      const share = Math.round((item.value / total) * 100);
      return `
        <div class="mb-3">
          <div class="d-flex justify-content-between align-items-baseline mb-1">
            <span class="fw-semibold small">${item.label}</span>
            <span class="font-mono small tabular-nums" style="color: #515954;">
              ${item.value} <span class="text-muted">(${share}%)</span>
            </span>
          </div>
          <div class="dg-bar-track">
            <div style="width: ${pct}%; height: 100%; background-color: ${item.color}; border-radius: 999px;"></div>
          </div>
        </div>
      `;
    })
    .join("");

  chartContainer.innerHTML = `<div class="w-100">${rowsHtml}</div>`;
});
