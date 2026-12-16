# Python Security Checker

A static analysis tool that reads Python source code and reports insecure coding patterns such as SQL injection, hard-coded passwords, unsafe `eval`, and path traversal. It never runs the code it checks. It parses the code into an Abstract Syntax Tree (AST) with Python's `ast` module and walks the tree with a set of rules.

Course project for **Programming Languages** (Topic 13: Programming Language Security Analyzer).

**Team:** Name Surname (Student ID), Name Surname (Student ID)

**Live demo:** https://security-analyzer-kis9jgjcg4h8hp5utkikpc.streamlit.app/

## What it does

You give it Python code. It returns a list of problems, each with the line number, a risk level (high, medium, low), an explanation, and a suggestion for how to fix it. It works in two ways:

- **Web app:** paste code into a box and press *Check code*. The *Random example* button loads a different insecure program each time, and *Safe example* shows a fixed program with no findings.
- **Command line:** scan a file or a whole folder and write a text, JSON or HTML report. This can be used in a build pipeline, because the exit code is `1` when a high-risk problem is found.

## Run it

Requires Python 3.9 or newer.

Web app (needs `pip install -r requirements.txt` once):

```bash
python -m streamlit run app.py
```

On Windows you can also double-click `run_app.bat`.

Command line (no extra packages needed):

```bash
python -m secanalyzer samples/vulnerable_app.py              # text report
python -m secanalyzer samples/ --format html -o report.html  # HTML report
python -m secanalyzer samples/ --format json --min-severity MEDIUM
```

Tests:

```bash
python -m unittest discover -s tests -v
```

## How it works

```mermaid
flowchart TD
    A[Python file or folder] --> B[cli.py: collect files]
    C[Pasted code in app.py] --> D
    B --> D[ast.parse: build the AST]
    D -->|SyntaxError| X[Syntax finding]
    D --> E[SecurityVisitor walks the tree]
    E --> E1[Imports: resolve aliases]
    E --> E2[Assignments: hard-coded secrets, tainted variables]
    E --> E3[Calls: eval, shell, SQL, pickle, hashes, open]
    E --> E4[Except handlers]
    E --> E5[Function definitions: type hints]
    E1 & E2 & E3 & E4 & E5 --> F[List of findings]
    X --> F
    F --> G[report.py: text, JSON, HTML]
    F --> H[app.py: results table]
```

| File | Purpose |
|---|---|
| `secanalyzer/analyzer.py` | The rule engine (`SecurityVisitor`) and the rule definitions |
| `secanalyzer/report.py` | Text, JSON and HTML output |
| `secanalyzer/cli.py` | Command line interface |
| `app.py` | Streamlit web interface |
| `samples/` | An insecure program, its fixed version, and six more insecure examples |
| `tests/` | Unit tests for every rule |

Two details worth knowing:

- **Import aliases are resolved.** `import subprocess as sp` followed by `sp.run(..., shell=True)` is still detected.
- **Simple taint tracking.** A value that comes from `input()`, `sys.argv` or a web request (Flask or Django) is marked as user-controlled. If it reaches `open()` without passing through a sanitizer such as `os.path.basename` or `secure_filename`, the tool reports a path traversal problem (SEC013). Dynamic SQL strings are tracked through variables in a similar way (SEC004).

## Rules

| ID | Risk | What it looks for |
|---|---|---|
| SEC001 | High | `eval` and `exec` |
| SEC002 | High | `os.system`, `subprocess` with `shell=True` |
| SEC003 | High | Passwords and API keys written into the code |
| SEC004 | High | SQL built from strings (f-string, `+`, `%`, `.format`, also through a variable) |
| SEC005 | Medium | Bare `except:` and silently ignored errors |
| SEC006 | High | `pickle.load(s)`, `yaml.load` without a safe loader |
| SEC007 | Medium | MD5 and SHA-1 |
| SEC008 | Low | The `random` module used where a secure random source is needed |
| SEC009 | High | `verify=False` (TLS certificate check turned off) |
| SEC010 | Medium | `debug=True` on a web app |
| SEC011 | Medium | `tempfile.mktemp` |
| SEC012 | Low | Missing type hints |
| SEC013 | High | Path traversal: user input reaching `open()` unsanitized |

## Limitations

- Works on Python only, and checks one file at a time. Data that arrives from another file is not followed.
- The data-flow analysis is deliberately simple. It tracks variables inside a file and does not separate scopes.
- False positives happen. For example, SEC012 warns about every function without type hints, and not every use of `random` is a security problem.
- False negatives happen too, for example indirect calls through `getattr` or code that builds `exec` calls in another way.
- It is a static tool. It cannot see what happens while the program runs, and it cannot test a running website.

Treat the output as a first check and review every finding by hand.

## Ideas for future work

- Support for `# nosec` comments on a line
- More rules, such as XML external entities (XXE) and `assert` used for validation
- CWE numbers in every report entry
- Following data across files and functions
