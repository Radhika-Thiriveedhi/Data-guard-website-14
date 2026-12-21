/* Upload dropzone, validation preview, category presets, and live custom regex tester */

document.addEventListener("DOMContentLoaded", () => {
  const dropzone = document.getElementById("dgDropzone");
  const fileInput = document.getElementById("dgFileInput");
  const fileInfoEl = document.getElementById("dgSelectedFile");
  const clientWarningEl = document.getElementById("dgClientFileWarning");
  const maxMb = Number(dropzone?.dataset.maxMb || 10);

  function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showSelectedFile(file) {
    if (!file) return;
    const ext = file.name.split(".").pop()?.toLowerCase() || "";
    if (clientWarningEl) {
      clientWarningEl.classList.add("d-none");
      clientWarningEl.textContent = "";
    }

    if (!["csv", "txt"].includes(ext)) {
      if (clientWarningEl) {
        clientWarningEl.textContent = `Unsupported extension ".${ext}". Please choose a .csv or .txt file.`;
        clientWarningEl.classList.remove("d-none");
      }
      if (fileInfoEl) fileInfoEl.classList.add("d-none");
      return;
    }

    if (file.size === 0) {
      if (clientWarningEl) {
        clientWarningEl.textContent = "This file is 0 bytes and has no data to scan.";
        clientWarningEl.classList.remove("d-none");
      }
      return;
    }

    if (file.size > maxMb * 1024 * 1024) {
      if (clientWarningEl) {
        clientWarningEl.textContent = `File size (${formatSize(file.size)}) exceeds the ${maxMb} MB limit.`;
        clientWarningEl.classList.remove("d-none");
      }
      return;
    }

    if (fileInfoEl) {
      fileInfoEl.textContent = `Ready: ${file.name} (${formatSize(file.size)})`;
      fileInfoEl.classList.remove("d-none");
    }
  }

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        showSelectedFile(fileInput.files[0]);
      }
    });

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("is-dragover");
      });
    });

    dropzone.addEventListener("drop", (e) => {
      const files = e.dataTransfer?.files;
      if (files && files.length > 0) {
        fileInput.files = files;
        showSelectedFile(files[0]);
      }
    });
  }

  // Quick category presets
  const categoryBoxes = Array.from(document.querySelectorAll(".dg-category-toggle"));
  document.getElementById("dgPresetAll")?.addEventListener("click", () => {
    categoryBoxes.forEach((box) => {
      box.checked = true;
    });
  });
  document.getElementById("dgPresetPii")?.addEventListener("click", () => {
    categoryBoxes.forEach((box) => {
      box.checked = ["detect_emails", "detect_phones", "detect_ids"].includes(box.name);
    });
  });

  // Live Custom Regex Rule dry-run tester
  const testBtn = document.getElementById("dgTestRuleBtn");
  const patternInput = document.getElementById("dgRulePattern");
  const sampleInput = document.getElementById("dgRuleSample");
  const outputBox = document.getElementById("dgRuleTestOutput");
  const csrfInput = document.querySelector('input[name="csrf_token"]');

  if (testBtn && patternInput && sampleInput && outputBox) {
    testBtn.addEventListener("click", async () => {
      outputBox.classList.remove("d-none", "dg-alert-danger", "dg-alert-success", "dg-alert-warning");
      try {
        const response = await fetch("/api/test-rule", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": csrfInput ? csrfInput.value : "",
          },
          body: JSON.stringify({
            pattern: patternInput.value,
            sample_text: sampleInput.value,
          }),
        });
        const data = await response.json();
        if (!response.ok || !data.ok) {
          outputBox.classList.add("dg-alert-danger");
          outputBox.textContent = data.error || "Unable to evaluate pattern.";
          return;
        }
        if (data.count === 0) {
          outputBox.classList.add("dg-alert-warning");
          outputBox.textContent = "Valid pattern, but 0 matches found in your test snippet.";
        } else {
          outputBox.classList.add("dg-alert-success");
          outputBox.textContent = `Matched ${data.count} value(s): ${data.matches.join(", ")}`;
        }
      } catch (_err) {
        outputBox.classList.add("dg-alert-danger");
        outputBox.textContent = "Network error while testing regex rule.";
      }
    });
  }
});
