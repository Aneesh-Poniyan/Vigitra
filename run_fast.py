"""
Vigitra Production Launch Script
Orchestrates the Flask API (via Waitress) and the DNS Proxy Server.
"""

import threading
import time
import sys
import subprocess
import os

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

def run_api():
    print("[SYSTEM] Starting Vigitra API Server (Waitress)...")
    try:
        from waitress import serve
        from app import app
        print(" -> Vigitra Dashboard UI: http://localhost:5000")
        print(" -> Health check endpoint: http://localhost:5000/api/health")
        print(" -> API Manifest:          http://localhost:5000/api/manifest")
        serve(app, host='0.0.0.0', port=5000, threads=12)
    except ImportError:
        print("[WARN] Waitress not found. Falling back to Flask dev server.")
        subprocess.run([sys.executable, "app.py"])

def run_dns():
    print("[SYSTEM] Starting Vigitra DNS Proxy Server on UDP port 5054...")
    try:
        from dns_server import run_dns_server
        run_dns_server()
    except Exception as e:
        print(f"[DNS] Direct DNS runner failed ({e}), falling back to subprocess...")
        subprocess.run([sys.executable, "dns_server.py"])

if __name__ == "__main__":
    print("=" * 65)
    print("      VIGITRA CYBERSECURITY PLATFORM — AUTONOMOUS DNS SIEM")
    print("=" * 65)
    
    api_thread = threading.Thread(target=run_api, daemon=True)
    dns_thread = threading.Thread(target=run_dns, daemon=True)
    
    api_thread.start()
    time.sleep(2)  # Give API time to load models
    dns_thread.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[SYSTEM] Shutting down Vigitra...")
        sys.exit(0)
