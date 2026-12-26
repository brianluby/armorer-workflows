"""rust-item-sha256-v1: bind literal wire assignments to Rust declarations."""

from pathlib import Path
import re
import subprocess
import tomllib

from . import common

_RUNTIME = Path(__file__).resolve().parent.parent
_HELPER = _RUNTIME / "rust-item/target/release/armorer-rust-item"
_ASSIGNMENT = re.compile(
    r'[ \t]*"([A-Za-z0-9_./+-]{1,1024}\.rs)::([A-Za-z_][A-Za-z0-9_]{0,127})"'
    r'[ \t]*=[ \t]*"([0-9a-f]{64})"[ \t]*(?:\r?\n)?'
)


def _input(root: Path, relative: str) -> bytes:
    path = root
    for part in relative.split("/"):
        if (not part or part.endswith(".") or part.lower() == ".git" or
                not any(entry.name == part for entry in path.iterdir())):
            raise ValueError("invalid Rust proof path")
        path /= part
        if path.is_symlink():
            raise ValueError("linked Rust proof path")
    data = common.read_input(root, relative)
    if path.stat().st_nlink != 1:
        raise ValueError("linked Rust proof input")
    return data


def _count_strings(value, counts):
    if isinstance(value, str):
        if value in counts:
            counts[value] += 1
    elif isinstance(value, (dict, list)):
        for child in value.values() if isinstance(value, dict) else value:
            _count_strings(child, counts)


def _claims(root, path, candidates):
    data = _input(root, path)
    # An assignment line can be inert text inside a multiline string.
    if b'"""' in data or b"'''" in data:
        return []
    document = tomllib.loads(data.decode("utf-8"))
    wire = document.get("wire")
    if not isinstance(wire, dict):
        return []
    counts = {value: 0 for _, value in candidates.values()}
    _count_strings(document, counts)
    claims = []
    for index, (line, value) in candidates.items():
        literal = _ASSIGNMENT.fullmatch(line)
        if not literal or literal[3] != value or counts[value] != 1 or data.count(value.encode()) != 1:
            continue
        relative, name, digest = literal.groups()
        if wire.get(f"{relative}::{name}") == digest:
            claims.append((relative, index, name, digest))
    return claims


def _verify(root, source, claims):
    error = "secret scan failed: Rust item verifier unavailable or invalid"
    header = "".join(f"{name} {digest}\n" for _, name, digest in claims)
    try:
        common.require(not _HELPER.is_relative_to(root) and _HELPER.resolve(strict=True) == _HELPER, error)
        result = subprocess.run([str(_HELPER)], cwd=_RUNTIME, env={}, timeout=5,
                                input=header.encode("ascii") + b"\n" + source,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        raise common.Failure(error) from None
    common.require(result.returncode == 0 and len(result.stdout) == len(claims) and
                   not result.stdout.strip(b"01"), error)
    return result.stdout


def proofs(root: Path, documents: dict) -> set[int]:
    """Return only proven indexes into the pending findings, parsing each source once."""
    sources = {}
    for path, candidates in documents.items():
        try:
            claims = _claims(root, path, candidates)
        except (common.Failure, OSError, ValueError, RecursionError, OverflowError):
            continue
        for relative, index, name, digest in claims:
            sources.setdefault(relative, []).append((index, name, digest))
    verified = set()
    for relative, claims in sources.items():
        try:
            source = _input(root, relative)
        except (common.Failure, OSError, ValueError):
            continue
        bits = _verify(root, source, claims)
        for (index, _, _), bit in zip(claims, bits, strict=True):
            if bit == ord("1"):
                verified.add(index)
    return verified
