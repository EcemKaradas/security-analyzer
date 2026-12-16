import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secanalyzer import analyze_source, analyze_file  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def ids(src):
    return {f.rule_id for f in analyze_source(src)}


class RuleTests(unittest.TestCase):
    # (rule, vulnerable snippet, safe snippet)
    CASES = [
        ("SEC001", "x = eval(s)\n", "import ast\nx = ast.literal_eval(s)\n"),
        ("SEC002", "import os\nos.system('ls ' + p)\n",
         "import subprocess\nsubprocess.run(['ls', p])\n"),
        ("SEC002", "import subprocess\nsubprocess.run(c, shell=True)\n",
         "import subprocess\nsubprocess.run(c, shell=False)\n"),
        ("SEC003", "password = 'abc123'\n", "import os\npassword = os.environ['PW']\n"),
        ("SEC003", "connect(api_key='k-123')\n", "connect(api_key=key)\n"),
        ("SEC004", "cur.execute('SELECT ' + x)\n", "cur.execute('SELECT ?', (x,))\n"),
        ("SEC004", "cur.execute(f'SELECT {x}')\n", "cur.execute('SELECT 1')\n"),
        ("SEC004", "q = 'a %s' % x\ncur.execute(q)\n", "q = 'a ?'\ncur.execute(q, (x,))\n"),
        ("SEC005", "try:\n    f()\nexcept:\n    g()\n",
         "try:\n    f()\nexcept ValueError as e:\n    g(e)\n"),
        ("SEC005", "try:\n    f()\nexcept ValueError:\n    pass\n",
         "try:\n    f()\nexcept ValueError:\n    print('bad')\n"),
        ("SEC006", "import pickle\npickle.loads(b)\n", "import json\njson.loads(b)\n"),
        ("SEC006", "import yaml\nyaml.load(t)\n", "import yaml\nyaml.safe_load(t)\n"),
        ("SEC007", "import hashlib\nhashlib.md5(b)\n", "import hashlib\nhashlib.sha256(b)\n"),
        ("SEC008", "import random\nrandom.randint(1, 9)\n",
         "import secrets\nsecrets.randbelow(9)\n"),
        ("SEC009", "requests.get(u, verify=False)\n", "requests.get(u)\n"),
        ("SEC010", "app.run(debug=True)\n", "app.run(debug=False)\n"),
        ("SEC011", "import tempfile\ntempfile.mktemp()\n",
         "import tempfile\ntempfile.mkstemp()\n"),
        ("SEC012", "def f(a):\n    return a\n", "def f(a: int) -> int:\n    return a\n"),
        ("SEC013", "open(input())\n", "open('data.txt')\n"),
        ("SEC013", "name = input()\nopen('/data/' + name)\n",
         "import os\nname = os.path.basename(input())\nopen('/data/' + name)\n"),
        ("SEC013", "import sys\nopen(sys.argv[1])\n", "import sys\nopen('a.txt')\n"),
        ("SEC013", "p = request.args.get('f')\nopen(p)\n", "p = 'a.txt'\nopen(p)\n"),
        ("SEC013", "open(f'/files/{input()}')\n", "open(f'/files/{1}')\n"),
    ]

    def test_rules_detect_and_stay_quiet(self):
        for rule, bad, good in self.CASES:
            with self.subTest(rule=rule, kind="vulnerable", src=bad):
                self.assertIn(rule, ids(bad))
            with self.subTest(rule=rule, kind="safe", src=good):
                self.assertNotIn(rule, ids(good))

    def test_import_alias_resolution(self):
        self.assertIn("SEC007", ids("import hashlib as h\nh.md5(b)\n"))
        self.assertIn("SEC006", ids("from pickle import loads\nloads(b)\n"))

    def test_reassigned_variable_is_no_longer_tainted(self):
        self.assertNotIn("SEC013", ids("p = input()\np = 'safe.txt'\nopen(p)\n"))

    def test_constant_concatenation_is_not_sql_injection(self):
        self.assertNotIn("SEC004", ids("cur.execute('SELECT ' + 'x')\n"))

    def test_syntax_error_is_reported(self):
        self.assertEqual(analyze_source("def (:\n")[0].rule_id, "SYNTAX")

    def test_line_numbers(self):
        findings = analyze_source("a = 1\nb = eval('2')\n")
        self.assertEqual(findings[0].line, 2)


class SampleFileTests(unittest.TestCase):
    def test_vulnerable_sample_triggers_every_rule(self):
        found = {f.rule_id for f in analyze_file(ROOT / "samples" / "vulnerable_app.py")}
        expected = {f"SEC{n:03d}" for n in range(1, 14)}
        self.assertEqual(expected - found, set())

    def test_safe_sample_is_clean(self):
        self.assertEqual(analyze_file(ROOT / "samples" / "safe_app.py"), [])


if __name__ == "__main__":
    unittest.main()
