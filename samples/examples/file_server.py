"""Small Flask app that serves files from a data folder."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/download")
def download():
    name = request.args.get("file")
    with open("/srv/files/" + name) as f:
        return f.read()


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run(debug=True)
