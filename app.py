"""Entry point:  python app.py  ->  http://127.0.0.1:5000

Debug mode is intentionally OFF (the Werkzeug debugger allows remote code
execution). For production use gunicorn - see docs/06_deployment_guide.md.
"""
from ssd import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
