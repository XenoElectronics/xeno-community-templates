#!/usr/bin/env python3
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RESERVED_PORTS = {80, 81, 443, 9443, 9444}
VAR_RX = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?\-+][^}]*)?\}")
SUSPICIOUS_SECRET_RX = re.compile(r"(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA|OPENSSH|EC) PRIVATE KEY-----)")

def detect_compose_cmd():
    for cand in (["docker", "compose"], ["docker-compose"], ["podman", "compose"]):
        if shutil.which(cand[0]) is None:
            continue
        chk = subprocess.run(cand + ["version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if chk.returncode == 0:
            return cand
    return None

def parse_env_file(fp: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not fp.is_file():
        return out
    for raw in fp.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            out[k] = v
    return out

def dummy_for_var(name: str) -> str:
    up = name.upper()
    if "PORT" in up:
        return "18080"
    if "CPU" in up:
        return "1.00"
    if "MEM" in up or "RAM" in up:
        return "512M"
    if up in ("PUID", "PGID", "UID", "GID"):
        return "1000"
    if "TZ" in up:
        return "Europe/Berlin"
    if "URL" in up:
        return "http://localhost:18080"
    return "xeno-ci-dummy"

def check_image_remote(image: str) -> tuple[bool, bool, str]:
    # returns (ok, skipped, detail)
    if shutil.which("docker") is None:
        return True, True, "docker CLI missing"
    last_err = ""
    for cmd in (["docker", "buildx", "imagetools", "inspect", image], ["docker", "manifest", "inspect", image]):
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if res.returncode == 0:
            return True, False, "ok"
        msg = (res.stderr or "").strip()
        if "unknown flag" in msg or "unknown command" in msg or "not a docker command" in msg:
            last_err = "docker inspect plugin unavailable"
            continue
        last_err = msg.splitlines()[-1] if msg else "inspect failed"
    if last_err == "docker inspect plugin unavailable":
        return True, True, last_err
    return False, False, last_err

def check_ports_text(compose_raw: str) -> list[int]:
    bad: list[int] = []
    for m in re.finditer(r'-\s*["\']?(?:\$\{[^}]+:-(\d+)\}|(\d+)):\d+', compose_raw):
        port = int(m.group(1) or m.group(2))
        if port in RESERVED_PORTS:
            bad.append(port)
    return bad

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-images", action="store_true", help="Verify remote image tags via imagetools/manifest inspect")
    ap.add_argument("--strict", action="store_true", help="Fail if docker compose CLI is missing")
    args = ap.parse_args()
    strict = args.strict or os.environ.get("CI", "").lower() == "true"

    repo = Path(".").resolve()
    docker_dir = repo / "docker"
    if not docker_dir.is_dir():
        print("ERROR: docker/ directory not found", file=sys.stderr)
        return 1

    compose_cmd = detect_compose_cmd()
    errors: list[str] = []
    warnings: list[str] = []
    checked_images: dict[str, tuple[bool, bool, str]] = {}

    if compose_cmd is None:
        msg = "No Docker Compose v2 CLI found (install docker-compose-plugin / docker-compose for local compose parsing)."
        if strict:
            print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        warnings.append(msg + " Skipping 'compose config' locally; CI will enforce it.")
    else:
        print(f"[INFO] Using Compose CLI: {' '.join(compose_cmd)}")

    compose_files = [
        p for p in sorted(docker_dir.rglob("*"))
        if p.is_file() and p.name.lower() in ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml")
    ]
    if not compose_files:
        print("ERROR: No community templates found under docker/", file=sys.stderr)
        return 1

    for cf in compose_files:
        tdir = cf.parent
        rel = tdir.relative_to(repo).as_posix()
        print(f"=== Checking {rel} ===")

        parts = tdir.relative_to(docker_dir).parts
        if len(parts) < 2:
            errors.append(f"{rel}: expected path docker/<Category>/<app>/")

        meta_p = tdir / "meta.json"
        if not meta_p.is_file():
            errors.append(f"{rel}: missing meta.json")
        else:
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                for req in ("name", "category", "description"):
                    if not isinstance(meta.get(req), str) or not meta[req].strip():
                        errors.append(f"{rel}/meta.json: missing or empty required field '{req}'")
            except Exception as e:
                errors.append(f"{rel}/meta.json: invalid JSON ({e})")

        compose_raw = cf.read_text(encoding="utf-8")
        if SUSPICIOUS_SECRET_RX.search(compose_raw):
            errors.append(f"{rel}: potential hardcoded secret/key detected in {cf.name}")

        env_map: dict[str, str] = {}
        for ef in (".env.example", ".env.template", "env.example"):
            if (tdir / ef).is_file():
                env_map = parse_env_file(tdir / ef)
                if SUSPICIOUS_SECRET_RX.search((tdir / ef).read_text(encoding="utf-8")):
                    errors.append(f"{rel}/{ef}: potential real secret/key detected")
                break
        for v in VAR_RX.findall(compose_raw):
            if v not in env_map or env_map[v] == "":
                env_map[v] = dummy_for_var(v)

        if compose_cmd is None:
            # Fallback static checks when Compose CLI is absent locally
            if "traefik_proxy" in compose_raw or "traefik." in compose_raw:
                errors.append(f"{rel}: must not contain traefik_proxy or traefik.* labels")
            for bad_port in check_ports_text(compose_raw):
                errors.append(f"{rel}: binds reserved host port {bad_port} (reserved: {sorted(RESERVED_PORTS)})")
            if "privileged: true" in compose_raw:
                warnings.append(f"{rel}: uses privileged: true - manual security review required")
            if "docker.sock" in compose_raw:
                warnings.append(f"{rel}: mounts docker.sock - manual security review required")
            continue

        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False, encoding="utf-8") as tf:
            for k, v in sorted(env_map.items()):
                tf.write(f"{k}={v}\n")
            tmp_env = Path(tf.name)

        try:
            proc = subprocess.run(
                compose_cmd + ["--env-file", str(tmp_env), "-f", str(cf), "config", "--format", "json"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            if proc.returncode != 0:
                errors.append(f"{rel}: compose config failed: {proc.stderr.strip()}")
                continue
            cfg = json.loads(proc.stdout)
        finally:
            tmp_env.unlink(missing_ok=True)

        networks = cfg.get("networks") or {}
        if "traefik_proxy" in networks:
            errors.append(f"{rel}: must not attach to 'traefik_proxy'")

        services = cfg.get("services") or {}
        if not services:
            errors.append(f"{rel}: no services defined")

        for sname, svc in services.items():
            if svc.get("privileged") is True:
                warnings.append(f"{rel} [{sname}]: uses privileged: true - manual security review required")

            labels = svc.get("labels") or {}
            label_keys = list(labels.keys()) if isinstance(labels, dict) else [str(x).split("=", 1)[0] for x in labels]
            if any(k.startswith("traefik.") for k in label_keys):
                errors.append(f"{rel} [{sname}]: must not contain traefik.* labels")

            for p in (svc.get("ports") or []):
                pub = str(p.get("published", "")).strip() if isinstance(p, dict) else ""
                if pub.isdigit() and int(pub) in RESERVED_PORTS:
                    errors.append(f"{rel} [{sname}]: binds reserved host port {pub} (reserved: {sorted(RESERVED_PORTS)})")

            for vol in (svc.get("volumes") or []):
                src = str(vol.get("source", "")) if isinstance(vol, dict) else ""
                if "docker.sock" in src:
                    warnings.append(f"{rel} [{sname}]: mounts docker.sock - manual security review required")

            img = str(svc.get("image", "")).strip()
            if not img:
                errors.append(f"{rel} [{sname}]: missing image")
            elif args.check_images:
                if img not in checked_images:
                    checked_images[img] = check_image_remote(img)
                ok, skipped, detail = checked_images[img]
                if not ok:
                    errors.append(f"{rel} [{sname}]: image '{img}' not found remotely ({detail})")
                elif skipped:
                    warnings.append(f"{rel} [{sname}]: skipped remote image check ({detail})")
                else:
                    print(f"  [IMG OK] {img}")

    print(f"\nValidated {len(compose_files)} template(s) | Warnings: {len(warnings)} | Errors: {len(errors)}")
    for w in warnings:
        print(f"  [WARN]  {w}")
    for e in errors:
        print(f"  [ERROR] {e}", file=sys.stderr)
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
