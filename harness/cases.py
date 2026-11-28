
"""Local case catalog, active selection, and durable canvas layouts."""

from datetime import datetime, timezone
import json
import math
import re

from .secrets import scrub
from .state import Investigation, save

TYPES = ("cti-campaign", "client-surface")
SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?")
NODE = re.compile(r"[a-f0-9]{64}")


def stamp():
    return datetime.now(timezone.utc).isoformat()


def read(path, default=None):
    if not path.exists() and default is not None:
        return default
    return json.loads(path.read_text(encoding="utf-8"))


class Catalog:
    def __init__(self, state, root):
        self.state = state
        self.root = root

    def directory(self, slug, *, existing=True):
        if not SLUG.fullmatch(slug) or slug == "legacy" or scrub(slug) != slug:
            raise ValueError("Invalid case slug")
        path = self.root / slug
        if path.resolve() != self.root / slug:
            raise ValueError("Case path must be local to its catalog")
        if existing and not (path / "case.json").is_file():
            raise ValueError("Unknown case")
        return path

    def active(self):
        return read(self.state / "active_case.json", {}).get("slug")

    def use(self, slug):
        self.directory(slug)
        save(self.state / "active_case.json", {"slug": slug})
        return self.metadata(slug)

    def metadata(self, slug):
        return read(self.directory(slug) / "case.json")

    def list(self):
        if not self.root.exists():
            return []
        return [self.metadata(path.name) for path in sorted(self.root.iterdir())
                if SLUG.fullmatch(path.name) and not path.is_symlink() and (path / "case.json").is_file()]

    def create(self, slug, case_type, title="", description="", tags=()):
        if case_type not in TYPES or len(title) > 120 or len(description) > 2000 or len(tags) > 12:
            raise ValueError("Invalid case metadata")
        clean_tags = sorted({scrub(tag.strip()) for tag in tags if 0 < len(tag.strip()) <= 40})
        now = stamp()
        row = {"slug": slug, "case_type": case_type, "title": scrub(title.strip() or slug),
               "description": scrub(description.strip()), "tags": clean_tags, "created_at": now, "updated_at": now}
        path = self.directory(slug, existing=False)
        path.mkdir(parents=True)
        save(path / "scope.json", {"investigation": row["title"], "allow": [], "exclude": []})
        save(path / "layout.json", {})
        Investigation(path, named=True).save()
        # A case is visible only when its metadata has been published.
        save(path / "case.json", row)
        return row

    def touch(self, slug):
        path = self.directory(slug)
        data = read(path / "case.json")
        data["updated_at"] = stamp()
        save(path / "case.json", data)

    def layout(self, path, patch):
        if not isinstance(patch, dict) or set(patch) != {"positions", "reset"}:
            raise ValueError("Invalid layout patch")
        positions = patch["positions"]
        if not isinstance(patch["reset"], bool) or not isinstance(positions, dict) or len(positions) > 500:
            raise ValueError("Invalid layout patch")
        for id_, point in positions.items():
            if not NODE.fullmatch(id_) or not isinstance(point, dict) or set(point) != {"x", "y"}:
                raise ValueError("Invalid graph position")
            if any(type(value) not in (int, float) or not math.isfinite(value) or abs(value) > 100000
                   for value in point.values()):
                raise ValueError("Graph position outside canvas limits")
        layout = {} if patch["reset"] else read(path / "layout.json", {})
        layout.update(positions)
        if len(layout) > 10000:
            raise ValueError("Layout has too many nodes")
        save(path / "layout.json", layout)
        return layout
