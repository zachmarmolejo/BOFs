#!/usr/bin/env python3
"""Masked-search CDP-Enable-BOF signature arrays against a chrome.dll/msedge.dll."""
import argparse, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pefile

# ---------------------------------------------------------------------------
# Helpers that were originally expected from a find_cdp_inputs module.
# That module is not shipped in this repo, so the two small utilities it
# provided are implemented inline here.
# ---------------------------------------------------------------------------

def compile_masked_pattern(sig: bytes, mask: list) -> bytes:
    r"""Build a regex pattern from *sig* and *mask*.

    For each byte position, if the corresponding mask value is non-zero the
    literal byte is emitted; otherwise a wildcard (`.`) is used.  The
    returned value is a *bytes* pattern suitable for ``re.finditer``.
    """
    parts = []
    for i, b in enumerate(sig):
        if i < len(mask) and mask[i]:
            parts.append(re.escape(bytes([b])))
        else:
            parts.append(b".")
    return b"".join(parts)


def get_section(pe, name: str):
    """Return ``(section, raw_data)`` for the PE section named *name*."""
    for section in pe.sections:
        if section.Name.rstrip(b"\x00").decode(errors="replace") == name:
            return section, section.get_data()
    raise ValueError(f"Section {name!r} not found in PE")


def load_uint8_arrays(source: Path):
    text = source.read_text(encoding="utf-8")
    arrays = {}
    for name, body in re.findall(
        r"static\s+const\s+(?:uint8_t|BYTE)\s+(\w+)\s*\[\s*\]\s*=\s*\{(.*?)\};",
        text,
        re.S,
    ):
        vals = []
        for value in body.split(","):
            v = value.strip()
            if v:
                vals.append(int(v, 0))
        arrays[name] = vals
    return arrays


def main():
    p = argparse.ArgumentParser()
    p.add_argument("pe", type=Path)
    p.add_argument("--bof-c", type=Path, default=ROOT / "cdp_enable_bof.c")
    p.add_argument("--iso-c", type=Path, default=ROOT / "cdp_enable_iso_bof.c")
    p.add_argument("--version", default="")
    args = p.parse_args()
    pe = pefile.PE(str(args.pe))
    text_section, text_data = get_section(pe, ".text")
    arrays = load_uint8_arrays(args.bof_c) if args.bof_c.exists() else {}
    iso_arrays = load_uint8_arrays(args.iso_c) if args.iso_c.exists() else {}
    out = {
        "version_note": args.version,
        "dll": str(args.pe),
        "dll_size": args.pe.stat().st_size,
        "image_size": hex(pe.OPTIONAL_HEADER.SizeOfImage),
        "hits": {},
        "iso_hits": {},
    }
    pairs = [
        ("CHROME_START_SIG", "CHROME_START_MASK"),
        ("OPERATOR_NEW_SIG", "OPERATOR_NEW_MASK"),
        ("CHROME_ENTRY1_SIG", "CHROME_ENTRY1_MASK"),
        ("EDGE_START_SIG", "EDGE_START_MASK"),
    ]
    for sig_key, mask_key in pairs:
        if sig_key not in arrays:
            out["hits"][sig_key] = {"error": "missing"}
            continue
        sig = bytes(arrays[sig_key])
        mask = arrays.get(mask_key, [1] * len(sig))
        pat = compile_masked_pattern(sig, mask)
        matches = [m.start() for m in re.finditer(pat, text_data, re.S)]
        out["hits"][sig_key] = {
            "count": len(matches),
            "unique": len(matches) == 1,
            "rvas": [hex(text_section.VirtualAddress + off) for off in matches[:12]],
        }
    for name in ("start", "new", "entry1", "entry0"):
        sig = iso_arrays.get(name + "_sig")
        mask = iso_arrays.get(name + "_mask")
        if not sig:
            out["iso_hits"][name] = {"error": "missing"}
            continue
        if mask is None:
            mask = [1] * len(sig)
        pat = compile_masked_pattern(bytes(sig), mask)
        matches = [m.start() for m in re.finditer(pat, text_data, re.S)]
        out["iso_hits"][name] = {
            "count": len(matches),
            "unique": len(matches) == 1,
            "rvas": [hex(text_section.VirtualAddress + off) for off in matches[:8]],
        }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
