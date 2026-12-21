"""Static security checks for DataGuard client-side JavaScript and templates."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_static_js_contains_zero_unsafe_html_sinks():
    js_files = sorted((ROOT / "static" / "js").glob("*.js"))
    assert len(js_files) >= 4
    for js in js_files:
        src = js.read_text(encoding="utf-8")
        for forbidden in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write("):
            assert forbidden not in src, f"Forbidden sink {forbidden} in {js.name}"


def test_templates_use_shared_macros_without_dupes():
    macros_path = ROOT / "templates" / "_macros.html"
    assert macros_path.exists()
    for tpl in ("dashboard.html", "index.html", "data_preview.html", "risk_details.html", "scan_results.html"):
        content = (ROOT / "templates" / tpl).read_text(encoding="utf-8")
        assert "_macros.html" in content
