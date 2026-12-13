"""Run a disposable, uncompressed FASTQ round trip with the three OmnisStream CLIs."""
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
import os
import shutil
import socket
import subprocess
import tempfile
import time


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def request(port, url, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", url, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(), response.getheader("Content-Range")
    finally:
        conn.close()


@contextmanager
def serve(repo):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # Local examples must never inherit a deployment catalog, peers or credentials.
    env = {k: v for k, v in os.environ.items() if not k.startswith("OMNISSTREAMD_")}
    process = subprocess.Popen([
        "omnisstreamd", "serve", "--bind", f"127.0.0.1:{port}",
        "--manifests-root", repo, "--parts-root", repo / "parts",
        "--disk-backend", "posix",
    ], env=env)
    try:
        for _ in range(100):
            check(process.poll() is None, "Service exited before becoming ready")
            try:
                if request(port, "/healthz")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)
        else:
            raise TimeoutError("Service failed to start")
        yield port
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def roundtrip(root):
    repo = root / "repo"
    source = root / "reads.fastq"
    data = b"".join(
        f"@R{i:05d}\nACGTACGTACGTACGT\n+\n!!!!!!!!!!!!!!!!\n".encode("ascii")
        for i in range(30000)
    )
    source.write_bytes(data)
    manifest = Path(subprocess.check_output([
        "omnisstream-adapters", "fastq-ingest", "--input", source, "--repo", repo,
        "--compression", "none", "--part-size-mib", "1",
    ], text=True, timeout=30).strip())
    check(manifest.is_file(), "Missing manifest")
    core = ["omnisstream", "--repo", repo]
    subprocess.run([*core, "verify", manifest], check=True, timeout=30)
    full = subprocess.check_output([*core, "cat", manifest], timeout=30)
    check(full == data, "Reconstructed bytes differ")
    stride = len(data) // 30000
    boundary = (2**20 // stride) * stride
    parts = [p for p in (repo / "parts").rglob("*") if p.is_file()]
    check(len(parts) == 2, "Expected two stored parts")
    first = next(p for p in parts if p.stat().st_size == boundary)
    start, stop = boundary - 16, boundary + 16
    expected = data[start:stop]
    chunk = subprocess.check_output([*core, "range", manifest, str(start), "32"], timeout=30)
    check(chunk == expected, "Core range differs")
    url = f"/v1/objects/{source.name}/versions/{manifest.parent.name}/cat"
    with serve(repo) as port:
        check(request(port, url)[:2] == (200, data), "Service read differs")
        header = {"Range": f"bytes={start}-{stop - 1}"}
        result = request(port, url, header)
        check(result == (206, expected, f"bytes {start}-{stop - 1}/{len(data)}"),
              "Service range differs")
        # Only modify a part created in the temporary repository.
        with first.open("r+b") as stream:
            original = stream.read(1)[0]
            stream.seek(0)
            stream.write(bytes([original ^ 1]))
        verify = subprocess.run([*core, "verify", manifest], capture_output=True, timeout=30)
        check(verify.returncode > 0, "Core did not reject a corrupt part")
        check(request(port, url)[0] == 409, "Service did not reject a corrupt part")
    print(f"Verified {len(data):,} bytes, a cross-part range and corruption rejection.")


if __name__ == "__main__":
    for command in ("omnisstream-adapters", "omnisstream", "omnisstreamd"):
        if shutil.which(command) is None:
            raise SystemExit(f"Missing {command} on PATH")
    with tempfile.TemporaryDirectory(prefix="omnisstream-example-") as directory:
        roundtrip(Path(directory))
