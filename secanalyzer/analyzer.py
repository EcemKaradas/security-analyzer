"""Static security analyzer for Python source code.

The analyzer parses source code into an Abstract Syntax Tree (AST) with the
standard `ast` module and walks the tree with a NodeVisitor. Each rule inspects
specific node types (calls, assignments, exception handlers, function
definitions) and records a Finding when an insecure pattern is detected.
"""
import ast
from dataclasses import dataclass, asdict

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

# rule_id: (severity, title, recommended fix)
RULES = {
    "SEC001": ("HIGH", "Dynamic code execution (eval/exec)",
               "Avoid eval/exec. Use ast.literal_eval for literals or explicit parsing."),
    "SEC002": ("HIGH", "OS command execution / shell injection risk",
               "Use subprocess.run([...], shell=False) with a list of arguments."),
    "SEC003": ("HIGH", "Hard-coded credential",
               "Load secrets from environment variables or a secret manager."),
    "SEC004": ("HIGH", "Possible SQL injection (dynamically built query)",
               "Use parameterized queries: cursor.execute(sql, (value,))."),
    "SEC005": ("MEDIUM", "Unsafe exception handling",
               "Catch specific exceptions and handle or log them; never swallow silently."),
    "SEC006": ("HIGH", "Unsafe deserialization",
               "Use json, or yaml.safe_load. Never unpickle untrusted data."),
    "SEC007": ("MEDIUM", "Weak hash algorithm (MD5/SHA-1)",
               "Use hashlib.sha256 or a password hash such as bcrypt/argon2."),
    "SEC008": ("LOW", "Non-cryptographic random number generator",
               "Use the secrets module for tokens, passwords and keys."),
    "SEC009": ("HIGH", "TLS certificate verification disabled",
               "Remove verify=False so certificates are validated."),
    "SEC010": ("MEDIUM", "Debug mode enabled",
               "Disable debug mode in production (debug=False)."),
    "SEC011": ("MEDIUM", "Insecure temporary file (tempfile.mktemp)",
               "Use tempfile.mkstemp or tempfile.NamedTemporaryFile."),
    "SEC012": ("LOW", "Missing type hints (type safety)",
               "Add parameter and return annotations and check them with mypy."),
    "SEC013": ("HIGH", "Path traversal (user-controlled file path)",
               "Sanitize the name with os.path.basename or werkzeug's secure_filename, "
               "or resolve the path and check it stays inside an allowed directory."),
}

SECRET_WORDS = ("password", "passwd", "pwd", "secret", "api_key", "apikey",
                "token", "private_key", "access_key")
SHELL_CALLS = {"os.system", "os.popen", "commands.getoutput"}
SUBPROCESS_CALLS = {"subprocess.run", "subprocess.call", "subprocess.Popen",
                    "subprocess.check_call", "subprocess.check_output"}
UNSAFE_LOADERS = {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads",
                  "shelve.open", "dill.load", "dill.loads"}
WEAK_HASHES = {"hashlib.md5", "hashlib.sha1"}
RANDOM_FUNCS = {"random.random", "random.randint", "random.choice",
                "random.randrange", "random.getrandbits", "random.choices"}
SQL_METHODS = {"execute", "executemany", "executescript"}

# --- path traversal (SEC013) ---
PATH_SINKS = {"open", "io.open", "os.remove", "os.unlink", "shutil.rmtree",
              "flask.send_file"}
SANITIZERS = ("os.path.basename", "secure_filename")        # suffix match
REQUEST_GETTERS = ("request.args.get", "request.form.get", "request.values.get",
                   "request.GET.get", "request.POST.get")   # suffix match
REQUEST_MAPS = ("request.args", "request.form", "request.values",
                "request.GET", "request.POST")              # suffix match


def _ends_with(name, suffixes):
    return bool(name) and any(name == s or name.endswith("." + s) for s in suffixes)


@dataclass
class Finding:
    rule_id: str
    severity: str
    line: int
    col: int
    message: str
    fix: str
    snippet: str

    def to_dict(self):
        return asdict(self)


def _is_dynamic_string(node):
    """True if the expression builds a string from non-constant parts."""
    if isinstance(node, ast.JoinedStr):  # f-string
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        # "a" + x   or   "a %s" % x
        return not (isinstance(node.left, ast.Constant)
                    and isinstance(node.right, ast.Constant))
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and (node.args or node.keywords)):
        return True
    return False


def _is_secret_name(name):
    name = name.lower()
    return any(word in name for word in SECRET_WORDS)


def _nonempty_str(node):
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)
            and node.value.strip() != "")


class SecurityVisitor(ast.NodeVisitor):
    def __init__(self, source):
        self.lines = source.splitlines()
        self.findings = []
        self.aliases = {}          # local name -> fully qualified name
        self.dynamic_vars = set()  # variables holding dynamically built strings
        self.user_vars = set()     # variables holding untrusted (user-supplied) data

    # ---- helpers -------------------------------------------------------
    def add(self, rule_id, node, detail=""):
        severity, title, fix = RULES[rule_id]
        line = getattr(node, "lineno", 0)
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        message = f"{title}: {detail}" if detail else title
        self.findings.append(Finding(rule_id, severity, line,
                                     getattr(node, "col_offset", 0),
                                     message, fix, snippet))

    def qualname(self, node):
        """Resolve a call target like `np.random.rand` or an aliased import."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
            return ".".join(reversed(parts))
        return None

    def is_user_input(self, node):
        """True if the expression is, or is built from, untrusted input.

        Sources: input(), sys.argv, Flask/Django request parameters.
        Sanitizers (os.path.basename, secure_filename) make a value safe.
        """
        if isinstance(node, ast.Call):
            name = self.qualname(node.func)
            if _ends_with(name, SANITIZERS):
                return False
            if name == "input" or _ends_with(name, REQUEST_GETTERS):
                return True
            if isinstance(node.func, ast.Attribute) and self.is_user_input(node.func.value):
                return True  # e.g. input().strip()
            return (any(self.is_user_input(a) for a in node.args)
                    or any(self.is_user_input(k.value) for k in node.keywords))
        if isinstance(node, ast.Name):
            return node.id in self.user_vars or self.aliases.get(node.id) == "sys.argv"
        if isinstance(node, ast.Attribute):
            return self.qualname(node) == "sys.argv"
        if isinstance(node, ast.Subscript):
            base = self.qualname(node.value)
            if base == "sys.argv" or _ends_with(base, REQUEST_MAPS):
                return True
            return self.is_user_input(node.value)
        if isinstance(node, ast.JoinedStr):
            return any(self.is_user_input(v.value) for v in node.values
                       if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            return self.is_user_input(node.left) or self.is_user_input(node.right)
        return False

    @staticmethod
    def kw(node, name):
        for k in node.keywords:
            if k.arg == name:
                return k.value
        return None

    # ---- imports (alias tracking) -------------------------------------
    def visit_Import(self, node):
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                root = a.name.split(".")[0]
                self.aliases[root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.generic_visit(node)

    # ---- assignments ---------------------------------------------------
    def _target_names(self, target):
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, ast.Attribute):
            return [target.attr]
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and isinstance(target.slice.value, str):
            return [target.slice.value]
        return []

    def _check_assignment(self, targets, value, node):
        names = [n for t in targets for n in self._target_names(t)]
        if value is not None and _nonempty_str(value):
            for n in names:
                if _is_secret_name(n):
                    self.add("SEC003", node, f"'{n}' is assigned a string literal")
                    break
        if value is not None and _is_dynamic_string(value):
            for t in targets:
                if isinstance(t, ast.Name):
                    self.dynamic_vars.add(t.id)
        # taint tracking for SEC013: remember which variables hold user input
        if value is not None:
            tainted = self.is_user_input(value)
            for t in targets:
                if isinstance(t, ast.Name):
                    if tainted:
                        self.user_vars.add(t.id)
                    else:
                        self.user_vars.discard(t.id)  # reassigned with a safe value

    def visit_Assign(self, node):
        self._check_assignment(node.targets, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self._check_assignment([node.target], node.value, node)
        self.generic_visit(node)

    # ---- calls ---------------------------------------------------------
    def visit_Call(self, node):
        name = self.qualname(node.func)

        if name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            self.add("SEC001", node, f"{name}()")

        if name in SHELL_CALLS:
            self.add("SEC002", node, f"{name}()")
        elif name in SUBPROCESS_CALLS:
            shell = self.kw(node, "shell")
            if isinstance(shell, ast.Constant) and shell.value is True:
                self.add("SEC002", node, f"{name}(shell=True)")

        if name in UNSAFE_LOADERS:
            self.add("SEC006", node, f"{name}()")
        elif name in ("yaml.load", "yaml.load_all"):
            loader = self.kw(node, "Loader")
            loader_name = self.qualname(loader) if loader is not None else None
            if loader_name is None or "Safe" not in loader_name:
                self.add("SEC006", node, f"{name}() without SafeLoader")

        if name in WEAK_HASHES:
            self.add("SEC007", node, f"{name}()")

        if name in RANDOM_FUNCS:
            self.add("SEC008", node, f"{name}()")

        verify = self.kw(node, "verify")
        if isinstance(verify, ast.Constant) and verify.value is False:
            self.add("SEC009", node, "verify=False")

        debug = self.kw(node, "debug")
        if (isinstance(debug, ast.Constant) and debug.value is True
                and name and name.endswith(".run")):
            self.add("SEC010", node, "debug=True")

        if name == "tempfile.mktemp":
            self.add("SEC011", node, "tempfile.mktemp()")

        if name in PATH_SINKS and node.args and self.is_user_input(node.args[0]):
            self.add("SEC013", node, f"{name}() receives a path built from user input")

        # SQL injection: cursor.execute(<dynamic string>)
        if isinstance(node.func, ast.Attribute) and node.func.attr in SQL_METHODS and node.args:
            q = node.args[0]
            if _is_dynamic_string(q):
                self.add("SEC004", node, "query is built with string formatting/concatenation")
            elif isinstance(q, ast.Name) and q.id in self.dynamic_vars:
                self.add("SEC004", node, f"query variable '{q.id}' was built dynamically")

        # hard-coded credentials passed as keyword arguments, e.g. connect(password="x")
        for k in node.keywords:
            if k.arg and _is_secret_name(k.arg) and _nonempty_str(k.value):
                self.add("SEC003", node, f"keyword argument '{k.arg}' is a string literal")
                break

        self.generic_visit(node)

    # ---- exceptions ----------------------------------------------------
    def visit_ExceptHandler(self, node):
        swallowed = all(isinstance(s, (ast.Pass, ast.Continue)) for s in node.body)
        if node.type is None:
            self.add("SEC005", node, "bare 'except:' catches everything")
        elif swallowed:
            self.add("SEC005", node, "exception is silently ignored")
        self.generic_visit(node)

    # ---- type safety ---------------------------------------------------
    def _check_function(self, node):
        args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        args = [a for a in args if a.arg not in ("self", "cls")]
        missing_param = [a.arg for a in args if a.annotation is None]
        if missing_param or node.returns is None:
            parts = []
            if missing_param:
                parts.append("parameters without hints: " + ", ".join(missing_param))
            if node.returns is None:
                parts.append("no return annotation")
            self.add("SEC012", node, f"function '{node.name}' has " + "; ".join(parts))
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._check_function(node)


def analyze_source(source, filename="<string>"):
    """Analyze a source string and return a list of Finding objects."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as e:
        return [Finding("SYNTAX", "HIGH", e.lineno or 0, e.offset or 0,
                        f"Syntax error: {e.msg}", "Fix the syntax error first.",
                        (e.text or "").strip())]
    visitor = SecurityVisitor(source)
    visitor.visit(tree)
    return sorted(visitor.findings,
                  key=lambda f: (f.line, SEVERITY_ORDER.get(f.severity, 9)))


def analyze_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        return analyze_source(fh.read(), filename=str(path))
