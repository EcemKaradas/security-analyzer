"""Web interface for the Python Security Analyzer.

Run with:   python -m streamlit run app.py
"""
import html
import random
import re
from pathlib import Path

import streamlit as st

from secanalyzer import analyze_source, RULES
from secanalyzer import report

SAMPLES = Path(__file__).parent / "samples"
RISK = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

st.set_page_config(page_title="Python Security Checker", page_icon="🛡️", layout="centered",
                   initial_sidebar_state="collapsed")

st.markdown("""
<style>
:root{--bg:#1E1D1B;--panel:#262522;--line:#3A3834;--text:#ECE9E4;--muted:#A39E96;
      --accent:#F2C14E;--red:#E5534B;--orange:#E58A3A;--blue:#78A6D6;--green:#6BBF59;}
html, body, [class*="css"], .stApp{font-family:'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;}
#MainMenu, footer, [data-testid="stDecoration"], [data-testid="stToolbar"]{display:none !important;}
header[data-testid="stHeader"]{background:transparent;height:0;}
.block-container{max-width:980px;padding-top:1.6rem;padding-bottom:3rem;}

.topbar{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding:0 0 .9rem 0;margin-bottom:3.2rem;}
.topbar .logo{font-weight:700;font-size:1.1rem;color:var(--text);}
.topbar .logo i{display:inline-block;width:.75rem;height:.75rem;background:var(--accent);margin-right:.6rem;border-radius:2px;}
.topbar .tag{color:var(--muted);font-size:.9rem;}

h1.main{text-align:center;font-size:2.1rem;font-weight:600;line-height:1.25;margin:0 0 .7rem 0;padding:0;color:var(--text);}
p.lead{text-align:center;color:var(--muted);font-size:1.05rem;max-width:34rem;margin:0 auto 2rem auto;}

textarea{font-family:Consolas,'Courier New',monospace !important;font-size:.92rem !important;line-height:1.5 !important;border-radius:4px !important;}
.stButton > button, .stDownloadButton > button{border-radius:4px;font-weight:600;padding:.55rem 1.3rem;border:1px solid var(--line);background:transparent;color:var(--text);}
.stButton > button:hover{border-color:var(--muted);color:var(--text);}
.stButton > button[kind="primary"], button[data-testid="stBaseButton-primary"]{background:var(--accent);border-color:var(--accent);color:#1E1D1B;}
.stButton > button[kind="primary"]:hover{background:#F6CD6A;border-color:#F6CD6A;color:#1E1D1B;}
div[data-testid="stExpander"]{border:1px solid var(--line);border-radius:4px;}

h2.sec{font-size:1.25rem;font-weight:600;margin:2.8rem 0 1.2rem 0;padding:0 0 .6rem 0;border-bottom:1px solid var(--line);color:var(--text);}

.score{display:flex;align-items:center;gap:1.6rem;margin:0 0 1.8rem 0;}
.ring{flex:none;width:92px;height:92px;border-radius:50%;border:6px solid var(--muted);display:flex;align-items:center;justify-content:center;font-size:2rem;font-weight:700;color:var(--text);}
.ring.high{border-color:var(--red);} .ring.medium{border-color:var(--orange);} .ring.low{border-color:var(--blue);} .ring.clean{border-color:var(--green);}
.score .s1{font-size:1.4rem;font-weight:600;margin:0 0 .3rem 0;color:var(--text);}
.score .s2{margin:0;color:var(--muted);font-size:1rem;}
.score .s2 b{margin-left:1rem;}
.score .s2 b:first-child{margin-left:0;}
.c-high{color:var(--red);} .c-medium{color:var(--orange);} .c-low{color:var(--blue);}

table.det{border-collapse:collapse;width:100%;font-size:.95rem;}
table.det th{text-align:left;font-weight:600;font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);padding:.5rem .8rem;border-bottom:1px solid var(--line);}
table.det td{padding:.85rem .8rem;border-bottom:1px solid var(--line);vertical-align:top;}
table.det td.risk{font-weight:600;white-space:nowrap;}
table.det td.risk::before{content:"";display:inline-block;width:.6rem;height:.6rem;margin-right:.5rem;background:currentColor;}
table.det td.ln{color:var(--muted);font-family:Consolas,'Courier New',monospace;}
table.det .pt{font-weight:600;color:var(--text);}
table.det .pd{color:var(--muted);margin:.1rem 0 .5rem 0;}
table.det code{display:block;background:#171615;border:1px solid var(--line);border-radius:3px;padding:.35rem .6rem;font-family:Consolas,'Courier New',monospace;font-size:.82rem;color:#E8D9B0;white-space:pre-wrap;overflow-wrap:anywhere;}
table.det td.fix{color:#CFCBC4;}

.rtable{border-collapse:collapse;width:100%;font-size:.9rem;}
.rtable th{text-align:left;color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.05em;padding:.4rem .6rem;border-bottom:1px solid var(--line);}
.rtable td{padding:.45rem .6rem;border-bottom:1px solid var(--line);vertical-align:top;}
.rtable td.mono{font-family:Consolas,'Courier New',monospace;white-space:nowrap;color:var(--accent);}
.foot{text-align:center;color:var(--muted);font-size:.85rem;margin-top:3rem;}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------- helpers
def read_sample(name):
    return (SAMPLES / name).read_text(encoding="utf-8")


def random_example():
    """Load a different unsafe example each time the button is pressed."""
    files = sorted((SAMPLES / "examples").glob("*.py")) + [SAMPLES / "vulnerable_app.py"]
    last = st.session_state.get("last_example")
    choices = [f for f in files if f.name != last] or files
    pick = random.choice(choices)
    st.session_state.last_example = pick.name
    set_code(pick.read_text(encoding="utf-8"))


def set_code(text):
    st.session_state.code = text
    st.session_state.result = None


def load_upload():
    f = st.session_state.get("uploaded")
    if f is not None:
        set_code(f.getvalue().decode("utf-8", errors="replace"))


def detections_table(findings):
    rows = []
    for f in findings:
        sev = f.severity.lower()
        title, _, detail = f.message.partition(": ")
        rows.append(
            f"<tr><td class='risk c-{sev}'>{RISK.get(f.severity, f.severity)}</td>"
            f"<td class='ln'>{f.line}</td>"
            f"<td><div class='pt'>{html.escape(title)}</div>"
            + (f"<div class='pd'>{html.escape(detail)}</div>" if detail else "")
            + f"<code>{html.escape(re.sub(r' {2,}', ' ', f.snippet))}</code></td>"
            f"<td class='fix'>{html.escape(f.fix)}</td></tr>")
    return ("<table class='det'><thead><tr><th>Risk</th><th>Line</th><th>Problem</th>"
            f"<th>How to fix</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")


# ---------------------------------------------------------------- page
st.markdown("<div class='topbar'><span class='logo'><i></i>Python Security Checker</span>"
            "<span class='tag'>Static analysis for Python code</span></div>"
            "<h1 class='main'>Find security problems in your Python code</h1>"
            "<p class='lead'>Paste your code below. The checker lists what is unsafe and how to fix it. "
            "Your code is only read, never run.</p>", unsafe_allow_html=True)

if "code" not in st.session_state:
    st.session_state.code = ""
    st.session_state.result = None

st.text_area("Your code", key="code", height=300, label_visibility="collapsed",
             placeholder="Paste Python code here...")

b1, b2, b3, _ = st.columns([1.1, 1.3, 1.2, 2])
check = b1.button("Check code", type="primary")
b2.button("Random example", on_click=random_example)
b3.button("Safe example", on_click=set_code, args=(read_sample("safe_app.py"),))

with st.expander("Upload a .py file instead"):
    st.file_uploader("Python file", type=["py"], key="uploaded", on_change=load_upload,
                     label_visibility="collapsed")

if check:
    if st.session_state.code.strip():
        code = st.session_state.code
        st.session_state.result = (code, analyze_source(code, "your_code.py"))
    else:
        st.session_state.result = None
        st.warning("Paste some code first.")

result = st.session_state.get("result")
if result:
    code, findings = result
    st.markdown("<h2 class='sec'>Report</h2>", unsafe_allow_html=True)
    n = {s: sum(1 for f in findings if f.severity == s) for s in ORDER}
    if not findings:
        st.markdown("<div class='score'><div class='ring clean'>0</div><div>"
                    "<p class='s1'>No problems found</p>"
                    "<p class='s2'>This code passed all the checks.</p></div></div>",
                    unsafe_allow_html=True)
    else:
        worst = min(findings, key=lambda f: ORDER.get(f.severity, 9)).severity.lower()
        word = "problem" if len(findings) == 1 else "problems"
        st.markdown(
            f"<div class='score'><div class='ring {worst}'>{len(findings)}</div><div>"
            f"<p class='s1'>{len(findings)} {word} found in your code</p>"
            f"<p class='s2'><b class='c-high'>{n['HIGH']}</b> high risk"
            f"<b class='c-medium'>{n['MEDIUM']}</b> medium risk"
            f"<b class='c-low'>{n['LOW']}</b> low risk</p></div></div>",
            unsafe_allow_html=True)
        ordered = sorted(findings, key=lambda f: (ORDER.get(f.severity, 3), f.line))
        st.markdown(detections_table(ordered), unsafe_allow_html=True)
        st.write("")
        st.download_button("Download report", report.to_html({"your_code.py": findings}),
                           file_name="security_report.html", mime="text/html")

with st.expander("How does it work? What does it check?"):
    st.markdown(
        "The checker reads your code as text and turns it into a tree (an *abstract syntax tree*). "
        "It then looks for dangerous patterns in that tree. This is called **static analysis**. "
        "Nothing is executed, so unsafe code is never triggered.")
    rows = "".join(
        f"<tr><td class='mono'>{rid}</td><td>{html.escape(title)}</td></tr>"
        for rid, (_, title, _f) in RULES.items())
    st.markdown("<table class='rtable'><thead><tr><th>Rule</th><th>What it looks for</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>", unsafe_allow_html=True)

st.markdown("<p class='foot'>This tool can raise false alarms and miss problems. "
            "Treat it as a first check and review every finding.</p>", unsafe_allow_html=True)
