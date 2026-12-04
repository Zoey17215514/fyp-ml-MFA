import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # Debug mode exposes a code-running console, so it is OFF unless you ask for it (local development only):
    #   $env:FLASK_DEBUG="1"; python run.py
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", port=5000)
