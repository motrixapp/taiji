"""Compare two Taiji release binaries using a persisted waiting queue."""

import argparse
from collections import deque
import http.client
import json
import math
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def trial(binary, size):
    with tempfile.TemporaryDirectory() as directory:
        port = free_port()
        cmd = [
            str(binary), "--dir", directory,
            "--sqlite3-db-path", str(Path(directory) / "session.db"),
            "--enable-dht=false", "--enable-dht6=false", "--bt-lsd=false",
            "--rpc-secret=queue-bench", f"--rpc-listen-port={port}",
        ]
        with subprocess.Popen(cmd, cwd=directory, stdout=subprocess.DEVNULL) as daemon:
            rpc = http.client.HTTPConnection("127.0.0.1", port, timeout=15)

            def call(method, *args):
                body = json.dumps({
                    "id": 1, "jsonrpc": "2.0", "method": "taiji." + method,
                    "params": ["token:queue-bench", *args],
                })
                rpc.request("POST", "/jsonrpc", body, {"Content-Type": "application/json"})
                reply = json.loads(rpc.getresponse().read())
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply["result"]

            try:
                for _ in range(500):
                    try:
                        call("getVersion")
                        break
                    except ConnectionRefusedError:
                        rpc.close()
                        if daemon.poll() is not None:
                            raise RuntimeError(f"daemon exited with {daemon.returncode}")
                        time.sleep(0.02)
                else:
                    raise TimeoutError("timed out waiting for Taiji")

                queue = deque()
                for n in range(size):
                    gid = f"{n + 1:016x}"
                    reply = call("addUri", [f"http://127.0.0.1:1/{n}"], {"pause": "true", "gid": gid})
                    if reply != gid:
                        raise ValueError(f"unexpected admitted GID {reply}")
                    queue.append(gid)

                samples = []
                for i in range(40):
                    gid = queue.pop()
                    start = time.perf_counter_ns()
                    position = call("changePosition", gid, 0, "POS_SET")
                    elapsed = time.perf_counter_ns() - start
                    if position != 0:
                        raise ValueError(f"unexpected position {position}")
                    if i >= 8:
                        samples.append(elapsed / 1e6)
                    queue.appendleft(gid)
                order = [task["gid"] for task in call("tellWaiting", 0, size, ["gid"])]
                if order != list(queue):
                    raise ValueError("engine queue differs from acknowledged moves")
                return samples
            finally:
                rpc.close()
                daemon.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    binaries = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    for size in (64, 256):
        samples = {name: [] for name in binaries}
        for name in ("baseline", "candidate", "candidate", "baseline"):
            samples[name].extend(trial(binaries[name], size))
        for name, times in samples.items():
            times.sort()
            p50 = times[math.ceil(len(times) * 0.50) - 1]
            p95 = times[math.ceil(len(times) * 0.95) - 1]
            print(f"{size} tasks {name} n={len(times)} p50={p50:.3f} ms p95={p95:.3f} ms", flush=True)


if __name__ == "__main__":
    main()
