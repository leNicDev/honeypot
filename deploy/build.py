"""Builds the packages for Linux in dist/: python deploy/build.py"""
import gzip, hashlib, io, os, subprocess, tarfile, time
from pathlib import Path

root = Path(__file__).resolve().parent.parent
os.chdir(root)
dist = root / "dist"
dist.mkdir(exist_ok=True)
PROGRAMS = {"honeypot": "./cmd/honeypot", "honeypot-shipper": "./cmd/shipper"}
sums = []
for arch in ("amd64", "arm64"):
    name = f"honeypot-linux-{arch}"
    files = {"ARCHITECTURE": arch.encode() + b"\n"}
    for program, source in PROGRAMS.items():
        built = dist / "program.tmp"
        subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(built), source], check=True,
                       env={**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"})
        files[program] = built.read_bytes()
        built.unlink()
    for path in ["README.md", "LICENSE", "honeypot.example.toml", *map(str, sorted(Path("licenses").iterdir())),
                 "deploy/INSTALL.md", "deploy/install.sh", "deploy/uninstall.sh", "deploy/honeypot.service"]:
        path = Path(path).as_posix()
        files[path.removeprefix("deploy/")] = Path(path).read_bytes().replace(b"\r\n", b"\n")
    listed = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "deploy/monitoring"], check=True, capture_output=True, text=True).stdout
    for path in sorted(listed.splitlines()):
        files[path.removeprefix("deploy/")] = Path(path).read_bytes().replace(b"\r\n", b"\n")
    target = dist / f"{name}.tar.gz"
    files["README.md"] = files["README.md"].replace(b", or [deploy/docker/DOCKER.md](deploy/docker/DOCKER.md) for Docker", b"").replace(b"(deploy/", b"(")  # it is next to the guide there
    with open(target, "wb") as f, gzip.GzipFile("", "wb", 9, f, 0) as z, tarfile.open(fileobj=z, mode="w") as tar:
        for path, data in files.items():
            info = tarfile.TarInfo(f"{name}/{path}")
            info.size, info.mtime = len(data), int(time.time())
            info.mode = 0o755 if path in PROGRAMS or path.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(data))
    sums.append(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {target.name}\n")
    print(target, f"{target.stat().st_size / 1e6:.1f} MB")
(dist / "SHA256SUMS").write_text("".join(sums), newline="\n")
