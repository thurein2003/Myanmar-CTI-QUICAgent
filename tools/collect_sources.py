"""Fingerprint reviewed documents in memory and preserve only source metadata."""
from html.parser import HTMLParser
from urllib.error import URLError

from tools.common import dump, now, read, sha, validate_url

ARTICLE_SELECTORS = {"S01": "single-post-content", "S02": "single-post-content",
                     "S03": "articlebody", "S04": "article-content"}

FIELDS = {
    "id", "url", "title", "publisher", "author", "published", "category",
    "primary", "independence", "findings", "limitations", "reliability",
}


class Page(HTMLParser):
    def __init__(self, article_class=None):
        super().__init__()
        self.metadata = {}
        self.title = ""
        self.in_title = False
        self.article_class = article_class
        self.article_depth = 0
        self.article_pieces = []
        self.ignore = None

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        if tag == "div" and (self.article_depth or
                             self.article_class in dict(attrs).get("class", "").split()):
            self.article_depth += 1
        if self.article_depth and tag in {"script", "style", "svg"}:
            self.ignore = tag
        if tag == "meta":
            item = dict(attrs)
            key = item.get("property") or item.get("name")
            if key and item.get("content"):
                self.metadata[key.lower()] = item["content"]

    def handle_endtag(self, tag):
        if tag == "div" and self.article_depth:
            self.article_depth -= 1
        if tag == self.ignore:
            self.ignore = None
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        if self.article_depth and self.ignore is None:
            self.article_pieces.append(data)

    def article_fingerprint(self):
        text = " ".join(" ".join(self.article_pieces).split())
        return sha(text.encode("utf-8")) if text else None


def source_config(root):
    rows = read(root / "config/approved_sources.json")
    validate_sources(rows, {row["url"] for row in rows})
    return rows


def validate_sources(rows, approved, *, collected=False):
    ids, urls = set(), set()
    for row in rows:
        if (not FIELDS <= row.keys() or row["id"] in ids or row["url"] in urls
                or row["category"] not in {"primary_research", "secondary", "official_reference"}
                or type(row["primary"]) is not bool
                or row["primary"] != (row["category"] == "primary_research")):
            raise ValueError("Invalid or duplicate source record")
        validate_url(row["url"], approved)
        ids.add(row["id"])
        urls.add(row["url"])
        if collected and (row["retrieval_status"] not in {"VERIFIED", "UNAVAILABLE"}
                          or not row.get("retrieved_at")
                          or (row["retrieval_status"] == "VERIFIED"
                              and (not row.get("sha256") or not row.get("observed_title")))):
            raise ValueError("Invalid retrieval metadata")
    return {row["id"]: row for row in rows}


def collect(root, fetcher, offline):
    path = root / "sources/source_registry.json"
    if offline:
        return read(path)
    rows = []
    for entry in source_config(root):
        item = {**entry, "retrieved_at": now()}
        try:
            body, headers = fetcher.get(entry["url"], media=("text/html", "text/plain"))
            page = Page(ARTICLE_SELECTORS.get(entry["id"]))
            page.feed(body.decode("utf-8", errors="replace"))
            title = page.metadata.get("og:title") or page.title.strip()
            if not title and headers.get_content_type() == "text/plain" and entry["id"] == "S14":
                title = next((line.lstrip("# ") for line in body.decode().splitlines() if line.startswith("# ")), "")
            if not title:
                raise ValueError("No document title returned")
            item.update(
                retrieval_status="VERIFIED", sha256=sha(body), observed_title=title,
                article_sha256=page.article_fingerprint(),
                last_modified=page.metadata.get("article:modified_time") or headers.get("Last-Modified"),
                observed_publication=page.metadata.get("article:published_time"),
            )
        except (OSError, URLError, ValueError) as error:
            item.update(retrieval_status="UNAVAILABLE", error=str(error), sha256=None, last_modified=None)
        rows.append(item)
        dump(root / "sources/metadata" / (entry["id"] + ".json"), item)
    dump(path, rows)
    return rows
