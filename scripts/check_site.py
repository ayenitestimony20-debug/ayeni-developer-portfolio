from html.parser import HTMLParser
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]

class SiteParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []
        self.has_main = False
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "main":
            self.has_main = True
        if tag in {"a", "link"} and attrs.get("href"):
            self.links.append((tag, attrs["href"]))

index = ROOT / "index.html"
assert index.is_file(), "index.html missing"
html = index.read_text(encoding="utf-8")
parser = SiteParser()
parser.feed(html)
assert parser.has_main, "semantic <main> landmark missing"
assert "viewport" in html, "responsive viewport metadata missing"
assert "description" in html, "SEO description metadata missing"
assert parser.ids, "no HTML IDs found"
errors = []
for tag, href in parser.links:
    if href.startswith(("#", "mailto:", "https://", "http://", "tel:")):
        if href.startswith("#") and href[1:] not in parser.ids:
            errors.append(f"broken in-page anchor: {href}")
        continue
    target = (ROOT / href.split("#", 1)[0]).resolve()
    if ROOT.resolve() not in target.parents and target != ROOT.resolve():
        errors.append(f"local link escapes site root: {href}")
    elif not target.is_file():
        errors.append(f"missing local asset: {href}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    raise SystemExit(1)
print(f"PASS: semantic HTML, metadata and {len(parser.links)} local/external link references checked")
