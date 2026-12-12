"""Start the AutoMation Zero Trust IT/OT Cyber Range.

    python run.py            # dashboard on http://127.0.0.1:8000
    python run.py --port 8080
"""
from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from threading import Timer


def main() -> None:
    parser = argparse.ArgumentParser(description="AutoMation Zero Trust IT/OT Cyber Range")
    parser.add_argument("--host", default=os.environ.get("CR_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("CR_PORT", "8000")))
    parser.add_argument("--no-browser", action="store_true", help="do not open the dashboard automatically")
    args = parser.parse_args()
    if sys.version_info < (3, 10):
        sys.exit("Python 3.10 or newer is required.")
    try:
        import uvicorn
    except ImportError:
        sys.exit("Dependencies missing. Run:  python -m pip install -r requirements.txt")
    url = f"http://{args.host}:{args.port}"
    print(f"\n  AutoMation Zero Trust IT/OT Cyber Range\n  Dashboard: {url}\n  Stop with Ctrl+C\n")
    if not args.no_browser:
        Timer(1.5, lambda: webbrowser.open(url)).start()
    uvicorn.run("cyberrange.server:app", host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
