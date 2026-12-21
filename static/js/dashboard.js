/* Safe DOM Dashboard visualizers — offline & zero innerHTML sinks */

function buildCategoryRow(item, maxVal, total) {
  const pct = Math.round((item.value / maxVal) * 100);
  const share = Math.round((item.value / total) * 100);

  const row = document.createElement("div");
  row.className = "mb-3";
  row.setAttribute("data-category-row", item.key);

  const header = document.createElement("div");
  header.className = "d-flex justify-content-between align-items-baseline mb-1";

  const labelEl = document.createElement("span");
  labelEl.className = "fw-semibold small";
  labelEl.textContent = item.label;

  const metricEl = document.createElement("span");
  metricEl.className = "font-mono small tabular-nums";
  metricEl.style.color = "#515954";
  metricEl.textContent = `${item.value} `;

  const shareEl = document.createElement("span");
  shareEl.className = "text-muted";
  shareEl.textContent = `(${share}%)`;
  metricEl.appendChild(shareEl);

  header.appendChild(labelEl);
  header.appendChild(metricEl);

  const track = document.createElement("div");
  track.className = "dg-bar-track";

  const fill = document.createElement("div");
  fill.style.width = `${pct}%`;
  fill.style.height = "100%";
  fill.style.backgroundColor = item.color;
  fill.style.borderRadius = "999px";
  track.appendChild(fill);

  row.appendChild(header);
  row.appendChild(track);
  return row;
}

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
  chartContainer.replaceChildren();

  if (total === 0) {
    const emptyMsg = document.createElement("div");
    emptyMsg.className = "text-center py-4 text-muted small";
    emptyMsg.textContent = "Run your first file scan to populate category breakdown charts.";
    chartContainer.appendChild(emptyMsg);
    return;
  }

  const wrapper = document.createElement("div");
  wrapper.className = "w-100";
  series.forEach((item) => wrapper.appendChild(buildCategoryRow(item, maxVal, total)));
  chartContainer.appendChild(wrapper);
});
