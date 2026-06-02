from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

ZERO_PAD = 64


def norm_id(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    v = value.strip().lower()
    if not v.startswith("0x"):
        v = "0x" + v
    body = v[2:]
    if 0 < len(body) <= ZERO_PAD and all(c in "0123456789abcdef" for c in body):
        body = body.rjust(ZERO_PAD, "0")
    return "0x" + body


def short_id(value: Optional[str], width: int = 10) -> str:
    if not value:
        return ""
    if len(value) <= width * 2 + 2:
        return value
    return f"{value[:width]}…{value[-width:]}"


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Dict[str, Any]) -> None:
    ensure_dir(path.parent)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8")


ADDRESS_RE = re.compile(r"0x[a-f0-9]{1,64}", re.IGNORECASE)


def safe_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        if value.isdigit() or (value.startswith("-") and value[1:].isdigit()):
            return int(value)
    return None
