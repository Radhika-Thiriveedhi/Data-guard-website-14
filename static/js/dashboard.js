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
