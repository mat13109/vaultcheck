"""Read-only Bitwarden audit worker. Returns findings, safe labels and opaque settlement markers."""
import csv
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import resource
import secrets
import stat
import sys
import unicodedata
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

LIMIT = 64 * 1024 * 1024
MAX_LOGINS = 20000
MAX_LENGTH = 4096
MAX_SCORE_LENGTH = 72
sys.path.append(str(Path(__file__).resolve().parent / "lib"))


class AuditError(Exception):
    """Only these fixed error identifiers are sent to the UI."""


def restrict(online):
    import ctypes as c
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024**2,) * 2)
    if c.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
        raise AuditError("isolation")
    if online:
        return
    # Block new sockets in the offline worker before importing third-party code.
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(lib.seccomp_init(0x7fff0000))  # SCMP_ACT_ALLOW
    if not ctx:
        raise AuditError("isolation")
    try:
        for name in (b"socket", b"connect", b"socketpair"):
            call = lib.seccomp_syscall_resolve_name(name)
            if call < 0 or lib.seccomp_rule_add(ctx, 0x50001, call, 0):  # EPERM
                raise AuditError("isolation")
        if lib.seccomp_load(ctx):
            raise AuditError("isolation")
    finally:
        lib.seccomp_release(ctx)


@dataclass(slots=True, repr=False)
class Login:
    ref: str
    name: str
    password: str
    username: str = ""
    uris: tuple = ()
    item_id: str = ""
    folder: str = ""

    def marker(self, key):
        # Export positions change between scans. CSV has no Bitwarden item IDs.
        identity = self.item_id or [self.folder, self.name, self.username, self.uris]
        data = json.dumps([identity, self.password], ensure_ascii=False).encode()
        return hmac.digest(key, data, "sha256").hex()


def string(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise AuditError("format")
    value.encode("utf-8")  # Reject unpaired surrogates, including escaped ones in JSON.
    return value


def array(value):
    if value is None:
        return []
    if not isinstance(value, list):
        raise AuditError("format")
    return value


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise AuditError("format")
    return result


def in_recycle_bin(path):
    return any(part.strip().casefold() == "recycle bin" for part in path.split("/"))


def parse_json(text, history):
    data = json.loads(text, object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise AuditError("format")
    if data.get("encrypted") or ("encKeyValidation_DO_NOT_EDIT" in data and "data" in data):
        raise AuditError("encrypted")
    if not isinstance(data.get("items"), list):
        raise AuditError("format")
    excluded = set()
    for folder in array(data.get("folders")):
        if not isinstance(folder, dict):
            raise AuditError("format")
        folder_id = string(folder.get("id"))
        if folder_id and in_recycle_bin(string(folder.get("name"))):
            excluded.add(folder_id)
    for number, item in enumerate(data["items"], 1):
        if not isinstance(item, dict) or type(item.get("type")) is not int:
            raise AuditError("format")
        if item["type"] in (2, 3, 4, 5):
            continue
        if item["type"] != 1:
            raise AuditError("format")
        folder_id = string(item.get("folderId"))
        if folder_id in excluded:
            yield None
            continue
        if not isinstance(item.get("login"), dict):
            raise AuditError("format")
        login = item["login"]
        for old in array(item.get("passwordHistory")):
            if not isinstance(old, dict):
                raise AuditError("format")
            if past := string(old.get("password")):
                history.add(past)
        uris = tuple(string(u.get("uri")) for u in array(login.get("uris")) if isinstance(u, dict))
        yield Login(str(number), string(item.get("name")), string(login.get("password")),
                    string(login.get("username")), uris, string(item.get("id")), folder_id)


def parse_csv(text):
    csv.field_size_limit(LIMIT)
    rows = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    names = rows.fieldnames or []
    if len(names) != len(set(names)) or not {"type", "name", "login_password"} <= set(names):
        raise AuditError("format")
    for number, row in enumerate(rows, 1):
        if None in row or None in row.values():
            raise AuditError("format")
        kind = row["type"].strip().lower()
        if kind in {"note", "secure note", "securenote", "card", "identity", "sshkey", "ssh key"}:
            continue
        if kind != "login":
            raise AuditError("format")
        folder = row.get("folder", "")
        if in_recycle_bin(folder):
            yield None
            continue
        yield Login(str(number), row["name"], row["login_password"], row.get("login_username", ""),
                    tuple(row.get("login_uri", "").split(",")), folder=folder)


def read_export(path):
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK | os.O_NOFOLLOW)) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise AuditError("read")
        kind = Path(path).suffix.lower()
        if kind == ".zip":
            # Never extract attachments or trust an archive path on the filesystem.
            with zipfile.ZipFile(source) as archive:
                vaults = [f for f in archive.infolist() if "/" not in f.filename
                          and "\\" not in f.filename and f.filename.lower().endswith(".json")]
                if len(vaults) != 1:
                    raise AuditError("zip")
                if vaults[0].flag_bits & 1:
                    raise AuditError("encrypted")
                if vaults[0].file_size > LIMIT:
                    raise AuditError("size")
                with archive.open(vaults[0]) as member:
                    raw = member.read(LIMIT + 1)
                kind = ".json"
        elif kind in {".json", ".csv"}:
            raw = source.read(LIMIT + 1)
        else:
            raise AuditError("format")
    if len(raw) > LIMIT:
        raise AuditError("size")
    return kind, raw.decode("utf-8-sig")


def load(paths):
    if not paths or len(paths) > 32:
        raise AuditError("size")
    entries, history = [], set()
    excluded = 0
    for pos, path in enumerate(paths, 1):
        try:
            kind, text = read_export(path)
            parsed = parse_json(text, history) if kind == ".json" else parse_csv(text)
            for entry in parsed:
                if entry is None:
                    excluded += 1
                    continue
                if len(entries) >= MAX_LOGINS or len(entry.password) > MAX_LENGTH:
                    raise AuditError("size")
                if len(paths) > 1:
                    entry.ref = f"{pos}.{entry.ref}"
                entries.append(entry)
        except AuditError as err:
            raise AuditError(err.args[0], pos) from None
        except OSError:
            raise AuditError("read", pos) from None
        except (ValueError, csv.Error, zipfile.BadZipFile, RecursionError, RuntimeError, EOFError):
            raise AuditError("format", pos) from None
    return entries, history, excluded


def normalize(value):
    return unicodedata.normalize("NFKC", value).casefold()


def context(entry):
    tokens = [entry.username.split("@")[0], entry.username, entry.name]
    tokens.extend(re.findall(r"[^\W_]+", entry.name + " " + entry.username))
    for uri in entry.uris:
        try:
            host = urlsplit(uri if "://" in uri else "//" + uri).hostname
            tokens.extend((host or "").split("."))
        except ValueError:
            continue
    return list(dict.fromkeys(normalize(t) for t in tokens if 3 <= len(t) <= 72
                              and t.lower() not in {"www", "com", "org", "net", "app", "login", "https"}))[:40]


def predictable(value):
    # zxcvbn's built-in keyboard patterns focus on English keyboards.
    plain = re.sub(r"[\W_]", "", value)
    stem = plain.rstrip("0123456789")
    keyboards = ("azertyuiop", "qsdfghjklm", "wxcvbn", "qwertyuiop", "asdfghjkl", "zxcvbnm")
    if len(stem) >= 5 and any(stem in line or stem[::-1] in line for line in keyboards):
        return "spatial"
    if stem in {"motdepasse", "bonjour", "bienvenue", "soleil", "jetaime", "password", "letmein", "changeme"}:
        return "dictionary"
    return None


def strength(entry):
    from zxcvbn import zxcvbn
    pw, inputs = entry.password, context(entry)
    reasons = []
    normalized = normalize(pw)
    if len(pw) < 8:
        reasons.append("veryShort")
    elif len(pw) < 15:
        reasons.append("short")
    if any(len(part) >= 4 and part in normalized for part in inputs):
        reasons.append("context")
    if len(pw) > MAX_SCORE_LENGTH:
        reasons.append("long")
    if len(pw) >= 6 and (len(set(normalized)) <= 3 or normalized in (normalized * 2)[1:-1]):
        reasons.append("repeat")
    if pattern := predictable(normalized):
        reasons.extend(["weak", pattern])
    if pw.isspace():
        reasons.append("blank")
    sample = pw[:MAX_SCORE_LENGTH]
    try:
        result = zxcvbn(sample, user_inputs=inputs)
    except (ValueError, OverflowError, IndexError, KeyError, ZeroDivisionError, RecursionError):
        return -1, reasons + ["unscored"], -1
    score = result["score"]
    if score <= 2:
        reasons.append("weak")
        for match in result["sequence"]:
            pattern = match["pattern"]
            if pattern in {"dictionary", "spatial", "sequence", "repeat", "date", "regex"}:
                reasons.append(pattern)
    elif score == 3 and "weak" not in reasons:
        reasons.append("fair")
    seconds = result["crack_times_seconds"]["offline_slow_hashing_1e4_per_second"]
    band = sum(seconds >= threshold for threshold in (1, 60, 3600, 86400, 31536000))
    return score, list(dict.fromkeys(reasons)), band if len(pw) <= MAX_SCORE_LENGTH else -1


def similar_groups(passwords, progress):
    from rapidfuzz import fuzz, process
    candidates = [p for p in passwords if len(p) >= 5]
    values = [normalize(p) for p in candidates]
    parent = list(range(len(values)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def link(i, j):
        parent[root(j)] = root(i)

    # Shared bases catch year/punctuation changes even when lengths differ.
    bases = {}
    for i, value in enumerate(values):
        core = re.sub(r"^[\W_\d]+|[\W_\d]+$", "", value)
        if len(core) >= 5:
            link(bases.setdefault(core, i), i)
        for part in re.split(r"[\W_]+", value):
            if len(part) >= 6 and len(part) * 2 >= len(value):
                link(bases.setdefault(part, i), i)
        if i % 100 == 0:
            progress("similar", i, len(values))
        # Compare distinct passwords, without storing a quadratic score matrix.
        for _, _, offset in process.extract_iter(value, values[i+1:], scorer=fuzz.ratio, score_cutoff=80):
            link(i, i + 1 + offset)

    groups = defaultdict(list)
    for i, pw in enumerate(candidates):
        groups[root(i)].append(pw)
    return group_ids(groups.values())


def group_ids(groups):
    grouped = sorted((g for g in groups if len(g) > 1), key=len, reverse=True)
    return {key: number for number, group in enumerate(grouped, 1) for key in group}


def lookup(prefix):
    connection = http.client.HTTPSConnection("api.pwnedpasswords.com", timeout=8)
    try:
        connection.request("GET", "/range/" + prefix, headers={
            "Add-Padding": "true", "User-Agent": "Vaultcheck/1.0", "Accept-Encoding": "identity"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError
        expected = response.length
        data = response.read(256 * 1024)
        if len(data) >= 256 * 1024 or (expected is not None and len(data) != expected):
            raise ValueError
        return parse_range(data)
    finally:
        connection.close()


def parse_range(data):
    lines = data.decode("ascii").splitlines()
    if len(lines) < 800:
        raise ValueError
    counts = {}
    for line in lines:
        if not re.fullmatch(r"[0-9A-Fa-f]{35}:[0-9]{1,15}", line):
            raise ValueError
        suffix, count = line.split(":")
        if suffix.upper() in counts:
            raise ValueError
        if int(count):
            counts[suffix.upper()] = int(count)
    if not counts:
        raise ValueError
    return counts


def breaches(passwords, progress):
    by_prefix = defaultdict(list)
    for pw in passwords:
        digest = hashlib.sha1(pw.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        by_prefix[digest[:5]].append((digest[5:], pw))
    prefixes = list(by_prefix)
    secrets.SystemRandom().shuffle(prefixes)
    found, failures = {}, 0
    for i, prefix in enumerate(prefixes):
        progress("breach", i, len(prefixes))
        try:
            counts = lookup(prefix)
        except (OSError, ValueError, http.client.HTTPException):
            failures += 1
            if failures >= 3:
                break
            continue
        for suffix, pw in by_prefix[prefix]:
            found[pw] = counts.get(suffix, 0)
    return found


def printable(value):
    return "".join(" " if c.isspace() else c for c in value if c.isprintable() or c.isspace()).strip()


def display_name(name):
    # Bound the text sent to Qt even if a malformed export puts a whole file in the name.
    return printable(name[:MAX_LENGTH]) + ("…" if len(name) > MAX_LENGTH else "")


def safe_title(name, secrets_by_length):
    title = display_name(name)
    chars = list(title)
    # Match the original text so overlapping passwords are covered too. NUL
    # cannot occur in printable text. Collapse each masked run to a fixed width.
    for length, values in secrets_by_length.items():
        for i in range(len(title) - length + 1):
            if title[i:i+length] in values:
                chars[i:i+length] = "\0" * length
    return re.sub("\0+", "••••", "".join(chars)), "\0" in chars


def name_tag(key, name):
    return hmac.digest(key, b"name\0" + name.encode(), "sha256").hex()


def reveal_name(request):
    # Reopen only the selected export and verify that the name is unchanged.
    # Never substitute a username, URI, or password field for a missing name.
    file_no, _, number = request["reveal"].rpartition(".")
    path = request["paths"][int(file_no or "1") - 1]
    key = bytes.fromhex(request["key"])
    entries, _, _ = load([path])
    for entry in entries:
        if entry.ref == number and entry.password and hmac.compare_digest(name_tag(key, entry.name), request["tag"]):
            return display_name(entry.name)
    raise AuditError("read")


def audit(entries, history, excluded=0, *, online=False, progress=lambda *_: None, key=None):
    grouped, secrets_by_length = defaultdict(list), defaultdict(set)
    for entry in entries:
        if entry.password:
            grouped[entry.password].append(entry.ref)
    if not grouped:
        raise AuditError("excluded" if excluded else "empty")
    for value in set(grouped) | history:
        if cleaned := printable(value[:MAX_LENGTH]):
            secrets_by_length[len(cleaned)].add(cleaned)
    reused = group_ids(grouped.values())
    rows = []
    for i, entry in enumerate(entries):
        if i % 25 == 0:
            progress("strength", i, len(entries))
        pw = entry.password
        if not pw:
            continue
        score, reasons, estimate = strength(entry)
        if pw in history:
            reasons.append("history")
        title, masked = safe_title(entry.name, secrets_by_length)
        row = dict(ref=entry.ref, title=title, masked=masked, marker=entry.marker(key) if key else entry.ref,
                   score=score, reasons=reasons, estimate=estimate, exact=reused.get(entry.ref, 0))
        if masked and key:
            row["nameTag"] = name_tag(key, entry.name)
        rows.append(row)
    similar = similar_groups(grouped, progress)
    hits = breaches(grouped, progress) if online else {}
    for row, item in zip(rows, (e for e in entries if e.password), strict=True):
        pw = item.password
        row["similar"] = similar.get(pw, 0)
        row["hits"] = hits.get(pw, -1)
        reasons = row["reasons"]
        row["weak"] = any(r in reasons for r in ("weak", "blank", "veryShort", "repeat"))
        if row["hits"] > 0 or row["exact"] or row["weak"]:
            row["priority"] = 2
        elif row["similar"] or reasons or (online and row["hits"] < 0):
            row["priority"] = 1
        else:
            row["priority"] = 0
    rows.sort(key=lambda r: (-r["priority"], -r["hits"], r["exact"] or MAX_LOGINS,
                             r["similar"] or MAX_LOGINS, r["score"]))
    return dict(rows=rows, skipped=len(entries)-len(rows), excluded=excluded, distinct=len(grouped),
                history=len(history), online=online, unchecked=len(grouped)-len(hits) if online else 0)


def demo(progress):
    data = {"items": [{"type": 1, "name": label, "login": {"password": pw}} for label, pw in [
        ("Cloud Mail", "password"), ("Studio", "password"),
        ("North Books", "citrus-train#2025"), ("Green Tickets", "Citrus-Train#2026"),
        ("Photo Club", "9nL^4ZRW+J$Ek4y^6p"), ("Forum", "123456"), ("Passkey", "")]]}
    data["folders"] = [{"id": "old", "name": "Recycle Bin/Old accounts"}]
    data["items"].append({"type": 1, "folderId": "old", "name": "Old mail", "login": {"password": "password"}})
    parsed = list(parse_json(json.dumps(data), set()))
    report = audit([e for e in parsed if e], {"citrus-train#2025"}, parsed.count(None), progress=progress)
    rows = report["rows"]
    if not (report["excluded"] == 1 and report["skipped"] == 1 and len(rows) == 6
            and sum(bool(r["exact"]) for r in rows) == 2
            and sum(bool(r["similar"]) for r in rows) == 2 and sum(r["weak"] for r in rows) >= 3
            and sum("history" in r["reasons"] for r in rows) == 1 and any(not r["priority"] for r in rows)):
        raise AuditError("demo")
    return report


def send(**msg):
    print(json.dumps(msg, ensure_ascii=True, separators=(",", ":")), flush=True)


def run():
    def progress(stage, done, total):
        send(stage=stage, done=done, total=total)
    try:
        request = json.load(sys.stdin)
        if "reveal" in request:
            restrict(False)
            send(name=reveal_name(request))
            return
        sample = request.get("demo") is True
        online = not sample and request.get("online") is True
        restrict(online)
        report = demo(progress) if sample else audit(*load(request["paths"]), online=online, progress=progress,
                                                    key=bytes.fromhex(request.get("key", "")))
        send(report=report, demo=sample)
    except AuditError as error:
        send(error=error.args[0], file=error.args[1] if len(error.args) > 1 else 0)
    except ImportError:
        send(error="dependencies")
    except MemoryError:
        send(error="size")
    except Exception:
        send(error="internal")


if __name__ == "__main__":
    run()
