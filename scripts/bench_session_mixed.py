"""Compare release builds under concurrent RPC polling, saving, and local downloads.

Run python3 scripts/bench_session_mixed.py BASELINE CANDIDATE. Each JSON line
contains milliseconds for one fresh session. All files and peers are local.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import threading
import time

from bench_queue_reorder import free_port


PAYLOAD = b"x" * 16_384


class PayloadHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()

    def do_GET(self):
        self.do_HEAD()
        self.wfile.write(PAYLOAD)

    def log_message(self, *_args):
        pass


def trial(binary, directory, url):
    port = free_port()

    clients = threading.local()
    connections = []
    connections_lock = threading.Lock()

    def call(method, *params):
        rpc = getattr(clients, "rpc", None)
        if rpc is None:
            rpc = clients.rpc = HTTPConnection("127.0.0.1", port, timeout=20)
            with connections_lock:
                connections.append(rpc)
        try:
            body = json.dumps({
                "id": 1, "jsonrpc": "2.0", "method": f"taiji.{method}",
                "params": ["token:bench", *params],
            })
            rpc.request("POST", "/jsonrpc", body)
            reply = json.loads(rpc.getresponse().read())
            if "error" in reply:
                raise RuntimeError(f"{method}: {reply['error']}")
            return reply["result"]
        except Exception:
            rpc.close()
            raise

    args = [
        str(binary), "--dir", str(directory), "--sqlite3-db-path", str(directory / "session.db"),
        f"--rpc-listen-port={port}", "--rpc-secret=bench",
        "--enable-dht=false", "--enable-dht6=false", "--bt-lsd=false",
    ]
    daemon = subprocess.Popen(args, cwd=directory, stdout=subprocess.DEVNULL)
    try:
        for _ in range(400):
            try:
                call("getVersion")
                break
            except ConnectionRefusedError:
                if daemon.poll() is not None:
                    raise RuntimeError(f"Taiji exited with {daemon.returncode}")
                time.sleep(0.01)
        else:
            raise TimeoutError("Taiji did not become ready")

        for i in range(512):
            call("addUri", [url], {"pause": "true", "out": f"parked-{i}"})
        start = threading.Barrier(4)

        def measure(method, repeats):
            start.wait()
            samples = []
            for _ in range(repeats):
                t = time.perf_counter_ns()
                call(method)
                samples.append((time.perf_counter_ns() - t) / 1e6)
            return samples

        with ThreadPoolExecutor(max_workers=3) as pool:
            pollers = [pool.submit(measure, "getGlobalStat", 160) for _ in range(2)]
            saves = pool.submit(measure, "saveSession", 4)
            start.wait()
            begin = time.perf_counter_ns()
            tasks = {
                call("addUri", [url], {"out": f"file-{i}", "split": "1"})
                for i in range(32)
            }
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                stopped = call("tellStopped", 0, 64, ["gid", "status"])
                if tasks == {r["gid"] for r in stopped if r["status"] == "complete"}:
                    break
                time.sleep(0.005)
            else:
                raise TimeoutError("downloads did not reach completion")
            batch = (time.perf_counter_ns() - begin) / 1e6
            for i in range(32):
                if (directory / f"file-{i}").read_bytes() != PAYLOAD:
                    raise ValueError(f"incorrect payload in file-{i}")
            return {"polls": [v for p in pollers for v in p.result()], "saves": saves.result(), "batch": batch}
    finally:
        for rpc in connections:
            rpc.close()
        daemon.terminate()
        try:
            daemon.wait(timeout=15)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--cycles", type=int, default=2, help="number of ABBA cycles")
    args = parser.parse_args()
    if args.cycles < 1:
        parser.error("--cycles must be positive")
    binaries = {"before": args.baseline.resolve(), "after": args.candidate.resolve()}
    with ThreadingHTTPServer(("127.0.0.1", 0), PayloadHandler) as source:
        worker = threading.Thread(target=source.serve_forever)
        worker.start()
        try:
            url = f"http://127.0.0.1:{source.server_port}/payload.bin"
            for name in ("before", "after", "after", "before") * args.cycles:
                with TemporaryDirectory() as directory:
                    samples = trial(binaries[name], Path(directory), url)
                print(json.dumps({"binary": name, **samples}), flush=True)
        finally:
            source.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
