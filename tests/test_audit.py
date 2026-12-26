"""Only synthetic local exports. All breach requests in this suite are mocked."""
import csv
import hashlib
import json
import random
import string
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch, Mock

WORKER = Path(sys.argv.pop(1)).absolute()
sys.path.insert(0, str(WORKER.parent))
import audit

STRONG = "8k2G#ZYooF4sJc!7jVx"
USER = "private-user@invalid.example"
SECRET = "private-notes-47be9499"


def login(pw, name="Account"):
    return {"type": 1, "name": name, "notes": SECRET, "login": {
        "username": USER, "password": pw, "totp": "private-token", "uris": [{"uri": "https://example.test/hidden"}]}}


def local(*values, online=False):
    return audit.audit([audit.Login(str(i), "Service", p) for i, p in enumerate(values)], set(), online)


def run_worker(*paths):
    request = json.dumps(dict(paths=list(map(str, paths))))
    proc = subprocess.run([sys.executable, "-IBS", str(WORKER)], input=request, capture_output=True,
                          text=True, timeout=15, check=True)
    if proc.stderr:
        raise AssertionError("Unexpected diagnostic data")
    return json.loads(proc.stdout.splitlines()[-1]), proc.stdout


class Formats(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def jsonfile(self, *items):
        path = self.root / "sample vault.JSON"
        path.write_text(json.dumps({"encrypted": False, "items": list(items)}), encoding="utf-8-sig")
        return path

    def csvfile(self, *passwords):
        path = self.root / "test.csv"
        with path.open("w", newline="", encoding="utf-8-sig") as file:
            csvfile = csv.writer(file)
            csvfile.writerow(["type", "name", "login_password", "login_username", "login_uri", "notes"])
            csvfile.writerow(["note", "Ignore", "", "", "", SECRET])
            for password in passwords:
                csvfile.writerow(["login", "Site", password, USER, "https://example.com", SECRET])
        return path

    def test_bom_json_types_and_skipped(self):
        path = self.jsonfile({"type": 2}, {"type": 3}, {"type": 4}, {"type": 5}, login(None), login(STRONG))
        report = audit.audit(*audit.load([path]), False)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["rows"][0]["ref"], "6")

    def test_csv_quotes_newlines_spaces_unicode(self):
        items = ['  🎨café, "a"\r\nrow  ', "Ab\nC", " leading", "trailing ", "123456", "🔑"]
        entries, _ = audit.load([self.csvfile(*items)])
        self.assertEqual([e.password for e in entries], items)

    def test_archived_vault_no_extraction(self):
        path = self.root / "sample.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("data.json", json.dumps({"items": [login(STRONG)]}))
            z.writestr("attachments/test.json", SECRET)
            z.writestr("../test.csv", "ignored")
        self.assertEqual(audit.load([path])[0][0].password, STRONG)
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_zip_ambiguous(self):
        path = self.root / "ambiguous.zip"
        with zipfile.ZipFile(path, "w") as z:
            for name in ("a.json", "b.json"):
                z.writestr(name, "{}")
        with self.assertRaisesRegex(audit.AuditError, "zip"):
            audit.load([path])

    def test_cross_file_reuse_and_immutable_inputs(self):
        paths = [self.jsonfile(login(STRONG)), self.csvfile(STRONG)]
        original = [p.read_bytes() for p in paths]
        report, output = run_worker(*paths)
        rows = report["report"]["rows"]
        self.assertEqual({r["ref"] for r in rows}, {"1.1", "2.2"})
        self.assertEqual([r["exact"] for r in rows], [1, 1])
        self.assertEqual([p.read_bytes() for p in paths], original)
        self.assertEqual(set(self.root.iterdir()), set(paths))
        for value in (STRONG, SECRET, USER, "private-token", "hidden", str(self.root),
                      hashlib.sha1(STRONG.encode()).hexdigest().upper()):
            self.assertNotIn(value, output)

    def test_history(self):
        a = login("new value")
        a["passwordHistory"] = [{"password": STRONG}, {"password": None}]
        report = audit.audit(*audit.load([self.jsonfile(a, login(STRONG))]), False)
        self.assertEqual(report["history"], 1)
        self.assertEqual([r["ref"] for r in report["rows"] if "history" in r["reasons"]], ["2"])

    def test_titles_are_filtered(self):
        path = self.jsonfile(login(STRONG, "pasted " + STRONG), login("abc", USER), login("hi", "☃\n\u202eOK"))
        report, output = run_worker(path)
        self.assertNotIn(STRONG, output)
        self.assertNotIn(USER, output)
        self.assertEqual(sorted(r["title"] for r in report["report"]["rows"]), ["", "", "☃OK"])

    def test_no_valid_subset_when_file_two_fails(self):
        damaged = self.root / "damaged.csv"
        damaged.write_text("type,name,login_password\nlogin,x,\"" + SECRET)
        report, output = run_worker(self.jsonfile(login(STRONG)), damaged)
        self.assertEqual(report, {"error": "format", "file": 2})
        self.assertNotIn(SECRET, output)

    def test_invalid_exports(self):
        for name, body in [("a.csv", "name,password\nb,c"), ("a.csv", "type,name,login_password\nlogin,n"),
                           ("a.csv", "name,type,login_password,login_password\nA,login,m,n"),
                           ("a.json", '{"items": [], "items": []}'), ("a.json", '{"items":[{"type":1}]}'),
                           ("a.json", '{"items":{}}'), ("a.json", '{"items":[{"type":1,"login":{"password":42}}]}'),
                           ("a.json", "not.json"), ("a.zip", "bad"), ("a.csv", "type,name,login_password\nother,n,m")]:
            with self.subTest(data=body):
                path = self.root / name
                path.write_text(body)
                with self.assertRaisesRegex(audit.AuditError, "format"):
                    audit.load([path])

    def test_encrypted_rejected_before_analysis(self):
        path = self.root / "vault.json"
        path.write_text(json.dumps({"encrypted": True, "data": SECRET}))
        report, output = run_worker(path)
        self.assertEqual(report["error"], "encrypted")
        self.assertNotIn(SECRET, output)

    def test_no_logins_is_not_a_pass(self):
        for items in [[], [login(None)], [{"type": 2}]]:
            with self.assertRaisesRegex(audit.AuditError, "empty"):
                audit.audit(*audit.load([self.jsonfile(*items)]), False)

    def test_size_limits(self):
        with patch.object(audit, "LIMIT", 64), self.assertRaisesRegex(audit.AuditError, "size"):
            audit.load([self.jsonfile(login(STRONG))])
        with self.assertRaisesRegex(audit.AuditError, "size"):
            audit.load([self.csvfile("v" * 4097)])

    def test_links_rejected(self):
        symlink = self.root / "sample.json"
        symlink.symlink_to(self.jsonfile(login(STRONG)))
        with self.assertRaisesRegex(audit.AuditError, "read"):
            audit.load([symlink])


class Findings(unittest.TestCase):
    def test_offline_by_default_no_requests(self):
        with patch.object(audit, "lookup", side_effect=AssertionError):
            self.assertFalse(local(STRONG)["online"])

    def test_sample(self):
        self.assertEqual(len(audit.demo(lambda *_: None)["rows"]), 6)

    def test_raw_comparison_case_whitespace_and_unicode(self):
        base = "Étonnant-voyage"
        r = local(base, base.lower(), " " + base, base + " ", "E\u0301tonnant-voyage", base)
        self.assertEqual(r["distinct"], 5)
        self.assertEqual(sum(bool(x["exact"]) for x in r["rows"]), 2)
        self.assertEqual({x["similar"] for x in r["rows"]}, {1})

    def test_only_exact_matches(self):
        r = local(STRONG, STRONG, "1", "1", "1", "")
        self.assertEqual([x["exact"] for x in r["rows"]], [1, 1, 1, 2, 2])
        self.assertTrue(all(not x["similar"] for x in r["rows"]))

    def test_variants(self):
        for values in [("MyPass1!", "MyPass2025", "MyPass_bank"), ("ab5$efgh", "ab5!efgh"),
                       ("12345giraffe", "Giraffe!!!!")]:
            self.assertEqual({r["similar"] for r in local(*values)["rows"]}, {1})

    def test_strength_flags(self):
        for value in ("123456", "P@ssw0rd", "motdepasse2026", "Azerty123456!", "  ", "🔑" * 25, "Qw9!" * 32):
            with self.subTest(length=len(value)):
                self.assertTrue(local(value)["rows"][0]["weak"])
        self.assertEqual(local(STRONG)["rows"][0]["priority"], 0)

    def test_strength_thresholds(self):
        for length, expected in [(7, "veryShort"), (8, "short"), (14, "short"), (15, None)]:
            flags = local(STRONG[:length])["rows"][0]["reasons"]
            self.assertEqual([r for r in flags if r in {"short", "veryShort"}], [expected] if expected else [])

    def test_non_ascii_context_and_malformed_uris(self):
        for value in ("Café", "Testname", "mango"):
            entry = audit.Login("1", "Café", value + "99!abc", "TestName@site.com", ("https://[", "https://mango.test"))
            self.assertIn("context", audit.strength(entry)[1])

    def test_estimates(self):
        self.assertEqual(local("password")["rows"][0]["estimate"], 0)
        self.assertEqual(local(STRONG)["rows"][0]["estimate"], 5)
        self.assertEqual(local(STRONG*5)["rows"][0]["estimate"], -1)

    def test_long_full_equality(self):
        prefix = STRONG * 6
        report = local(prefix + "A", prefix + "B")
        self.assertEqual(report["distinct"], 2)
        self.assertTrue(all("long" in r["reasons"] and not r["exact"] for r in report["rows"]))

    def test_meaningful_batch(self):
        randomizer = random.Random(1837)
        passwords = ["".join(randomizer.choices(string.ascii_letters + string.digits, k=20)) for _ in range(1000)]
        result = local(*passwords, passwords[10], passwords[43], passwords[80] + "!")
        self.assertEqual(result["distinct"], 1001)
        self.assertEqual(sum(bool(r["exact"]) for r in result["rows"]), 4)
        self.assertEqual(sum(bool(r["similar"]) for r in result["rows"]), 2)

    def test_scanner_stays_non_dumpable(self):
        code = """import ctypes, resource, sys
sys.path.insert(0,sys.argv[1])
import audit
audit.restrict(sys.argv[2] == "online")
assert ctypes.CDLL(None).prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
"""
        for mode in ("online", "offline"):
            subprocess.run([sys.executable, "-IBS", "-c", code, str(WORKER.parent), mode], timeout=4, check=True)

    def test_offline_socket_block(self):
        code = """import sys,socket
sys.path.insert(0,sys.argv[1])
import audit
audit.restrict(False)
try:
    socket.socket()
except PermissionError:
    sys.exit(0)
sys.exit(1)"""
        subprocess.run([sys.executable, "-IBS", "-c", code, str(WORKER.parent)], timeout=4, check=True)


class Breach(unittest.TestCase):
    def test_range_response(self):
        data = "\r\n".join(f"{i:035X}:{int(i==80)}" for i in range(830)).encode()
        self.assertEqual(audit.parse_range(data), {f"{80:035X}": 1})
        for broken in (b"", b"bad", data[:100], data + b"\nerror", b"0"*35+b":0\n"):
            with self.assertRaises(ValueError):
                audit.parse_range(broken)

    def test_only_five_character_prefix_and_padding(self):
        digest = hashlib.sha1(STRONG.encode()).hexdigest().upper()
        response = Mock(status=200, length=None)
        response.read.return_value = (digest[5:] + ":49\n" + "".join(f"{i:035X}:0\n" for i in range(900))).encode()
        with patch.object(audit.http.client, "HTTPSConnection") as connector:
            connection = connector.return_value
            connection.getresponse.return_value = response
            report = local(STRONG, STRONG, online=True)
            connector.assert_called_once_with("api.pwnedpasswords.com", timeout=8)
            self.assertEqual(connection.request.call_args.args, ("GET", "/range/" + digest[:5]))
            self.assertEqual(connection.request.call_args.kwargs["headers"]["Add-Padding"], "true")
            self.assertEqual([r["hits"] for r in report["rows"]], [49, 49])
            self.assertEqual(report["unchecked"], 0)
            self.assertNotIn(STRONG, str(connector.mock_calls))

    def test_partial_network_failure(self):
        with patch.object(audit, "lookup", side_effect=[{}, TimeoutError()]):
            report = local(STRONG, "ALTERNATE!78305", online=True)
            self.assertEqual(report["unchecked"], 1)
            self.assertEqual(sorted(r["hits"] for r in report["rows"]), [-1, 0])
            self.assertTrue(all(r["priority"] for r in report["rows"] if r["hits"] == -1))

    def test_redirect_or_rate_limit(self):
        for status in [301, 404, 429, 503]:
            with patch.object(audit.http.client, "HTTPSConnection") as connector:
                connector.return_value.getresponse.return_value.status = status
                report = local(STRONG, online=True)
                self.assertEqual(report["unchecked"], 1)
                self.assertEqual(connector.call_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
