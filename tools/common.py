"""Workspace paths, atomic output and bounded public document retrieval."""
import csv
import hashlib
import io
import json
import re
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
RAW = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
API = "https://api.github.com/repos/mitre-attack/attack-stix-data/"
DYNAMIC_URLS = (
    re.compile(re.escape(API) + r"commits/master"),
    re.compile(re.escape(RAW) + r"(?:master|[0-9a-f]{40})/index\.md"),
    re.compile(re.escape(RAW) + r"[0-9a-f]{40}/enterprise-attack/enterprise-attack-\d+\.\d+\.json"),
)
SOURCE_HOSTS = {
    "attack.mitre.org", "github.com", "www.seqrite.com",
    "thehackernews.com", "www.malwareinfo.app", "raw.githubusercontent.com",
}


def now():
    return datetime.now(timezone(timedelta(hours=7))).isoformat(timespec="seconds")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False) as stream:
        temp = Path(stream.name)
        stream.write(data)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def dump(path, data):
    write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(path, rows, fields):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({
            field: json.dumps(row[field], ensure_ascii=False)
            if isinstance(row[field], (list, dict)) else row[field]
            for field in fields
        })
    write(path, buffer.getvalue())


def config(root):
    value = read(root / "config/research_config.json")
    if (value["research_id"] != "MM-CTI-001" or value["timezone"] != "Asia/Bangkok"
            or value["budget_thb"] != 0 or not 1 <= value["timeout_seconds"] <= 60
            or type(value["attempts"]) is not int or not 1 <= value["attempts"] <= 3
            or not 0.5 <= value["minimum_interval_seconds"] <= 10
            or not 0.8 <= value["fuzzy_threshold"] <= 1
            or any(not isinstance(value[key], list) or not value[key]
                   or not all(isinstance(term, str) and term.strip() for term in value[key])
                   for key in ("terms", "related_terms"))):
        raise ValueError("Invalid research configuration")
    return value


def validate_url(url, approved):
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.username or parts.password or parts.port
            or parts.query or parts.fragment or re.search(r"[\s\\%]", url)
            or ".." in parts.path.split("/")):
        raise ValueError("Invalid public document URL")
    if any(pattern.fullmatch(url) for pattern in DYNAMIC_URLS):
        return
    if parts.netloc not in SOURCE_HOSTS or url not in approved:
        raise ValueError("URL outside approved public documents")


class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Redirect refused; review and approve the canonical URL explicitly")


class Fetcher:
    def __init__(self, options, source_urls):
        self.options = options
        self.source_urls = source_urls
        self.last_request = 0
        self.opener = urllib.request.build_opener(Redirects())

    def get(self, url, *, limit=4_000_000, media=("text/html",)):
        validate_url(url, self.source_urls)
        for attempt in range(self.options["attempts"]):
            delay = self.options["minimum_interval_seconds"]
            time.sleep(max(0, self.last_request + delay - time.monotonic()))
            self.last_request = time.monotonic()
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "MM-CTI-001/0.1 public research"})
                with self.opener.open(request, timeout=self.options["timeout_seconds"]) as response:
                    if response.headers.get_content_type() not in media or response.status != 200:
                        raise ValueError("Unexpected public response status or media type")
                    body = response.read(limit + 1)
                    if not body or len(body) > limit:
                        raise ValueError("Invalid public response size")
                    return body, response.headers
            except urllib.error.HTTPError as error:
                if error.code not in {500, 502, 503, 504} or attempt + 1 == self.options["attempts"]:
                    raise
            except (TimeoutError, urllib.error.URLError):
                if attempt + 1 == self.options["attempts"]:
                    raise
