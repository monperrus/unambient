"""An X25519 age identity from age-keygen, whatever its version (age 1.4 makes post-quantum ones by default,
which unambient's built-in age encryption does not support)."""
from __future__ import annotations

import subprocess
from pathlib import Path


def classic_keygen(ident: Path) -> str:
    """Write an X25519 identity to `ident`; return its recipient."""
    r = subprocess.run(["age-keygen", "-pq=false", "-o", str(ident)], capture_output=True, text=True, check=False)
    if r.returncode != 0:  # age < 1.4 has no -pq flag and makes X25519 keys
        ident.unlink(missing_ok=True)
        subprocess.run(["age-keygen", "-o", str(ident)], check=True, capture_output=True)
    return subprocess.run(["age-keygen", "-y", str(ident)], check=True, capture_output=True, text=True).stdout.strip()


def pq_keygen(ident: Path) -> str | None:
    """Write a post-quantum (mlkem768x25519) identity to `ident`; return its recipient, or None when this
    age-keygen predates age 1.4 and makes X25519 keys."""
    subprocess.run(["age-keygen", "-o", str(ident)], check=True, capture_output=True)
    if not ident.read_text().count("AGE-SECRET-KEY-PQ-1"):
        return None
    return subprocess.run(["age-keygen", "-y", str(ident)], check=True, capture_output=True, text=True).stdout.strip()
