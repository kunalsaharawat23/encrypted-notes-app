"""Entry point. Vercel imports the `app` object; on your computer run `python app.py`."""

from webapp import create_app

app = create_app()

if __name__ == "__main__":
    # Local use only. Debug mode stays off: its console can run arbitrary code.
    app.run(host="127.0.0.1", port=5000)
