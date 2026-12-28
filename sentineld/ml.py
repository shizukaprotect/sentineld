"""
A small trained classifier for values that no signature describes.

    from sentineld import scan_request
    scan_request("GET", "/search?q=...", ml=True)

It is off unless asked for. A signature says what it recognised; this model only says that a
value resembles the attacks it was trained on more than ordinary input. It is therefore
consulted only about values without a signature hit of MEDIUM or above, and what it
finds is ``model/attack_like_value`` with severity MEDIUM.

The model is a logistic regression over hashed pieces of the normalised text: runs of one
to three characters, and words with their neighbour. Digits count as one digit and letters
outside ASCII as one letter. The weights are in ``ml_model.json``; ``ml/`` in the repository
holds the training script and describes data, choice of threshold and results.
"""

from __future__ import annotations

import base64
import json
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import List, NamedTuple, Optional, Set, Tuple
from zlib import crc32

from .signatures import Finding, Severity, _decode_and_fold, _norm_forms

CATEGORY, TECHNIQUE = "model", "attack_like_value"
_SHIPPED = Path(__file__).with_name("ml_model.json")
BITS = 15
FEATURES = "chars-1-3,words-2,15,6"      # change it with anything that changes prepare() or pieces()
_MASK = (1 << BITS) - 1
# Longer values are judged by their beginning and end.
_HEAD, _TAIL = 1500, 500
# Too short to tell "Q&A" from a probe.
_SHORTEST = 6
# Text without any of these is ordinary, however it reads.
_ACTIVE = re.compile(r"[\"'`<>(){}\[\]|&;$\\/*#=%^~]")
_FOREIGN = re.compile(r"[^\x00-\x7f]+")
_DIGITS = str.maketrans("123456789", "000000000")
_WORD = re.compile(r"[a-z_]+|0+|[^a-z_0 ]")


class Model(NamedTuple):
    weights: Tuple[int, ...]    # one per hashed piece, -127 to 127
    scale: float
    bias: float
    threshold: float


def _shorten(text: str) -> str:
    return text if len(text) <= _HEAD + _TAIL else text[:_HEAD] + " " + text[-_TAIL:]


def prepare(value: str) -> str:
    """The text that is judged; "" for one that cannot be an attack."""
    if len(value) < _SHORTEST or value.isascii() and not _ACTIVE.search(value):
        return ""
    text = _shorten(_norm_forms(_decode_and_fold(_shorten(value)))[0]).strip()
    return text if len(text) >= _SHORTEST and _ACTIVE.search(text) else ""


def pieces(text: str) -> Set[int]:
    """The hashed features of a prepared text."""
    text = _FOREIGN.sub("\x7f", text).translate(_DIGITS)
    data = f"\x02{text}\x03".encode("ascii")
    found = {crc32(data[i:i + n]) & _MASK for n in (1, 2, 3) for i in range(len(data) - n + 1)}
    words = _WORD.findall(text)
    found.update([crc32(f"{a} {b}".encode("ascii"), 1) & _MASK for a, b in zip(["", *words], [*words, ""])])
    return found


@lru_cache(maxsize=1)
def load(path: Path = _SHIPPED) -> Model:
    """Raises :class:`ValueError` for a model that was not trained for these features."""
    data = json.loads(path.read_text(encoding="utf-8"))
    weights = tuple(b - 256 if b > 127 else b for b in base64.b64decode(data["weights"]))
    if data["features"] != FEATURES or len(weights) != 1 << BITS:
        raise ValueError(f"{path} was trained for other features; run ml/train.py again")
    return Model(weights, data["scale"], data["bias"], data["threshold"])


def _score(text: str, model: Model) -> float:
    found = pieces(text)
    return model.bias + model.scale * sum(map(model.weights.__getitem__, found)) / math.sqrt(len(found))


def score(value: str) -> Optional[float]:
    """How much a value resembles an attack; None if it holds nothing that could make it one."""
    text = prepare(value)
    return _score(text, load()) if text else None


def judge(value: str, where: str = "") -> List[Finding]:
    """The finding for a value that resembles attacks, or none."""
    text = prepare(value)
    if not text:
        return []
    model = load()
    reached = _score(text, model)
    if reached < model.threshold:
        return []
    return [Finding(CATEGORY, TECHNIQUE, Severity.MEDIUM,
                    "No rule matched, but the trained model finds that this value resembles attacks "
                    f"(score {reached:.1f}, reported from {model.threshold:.1f}).",
                    where, text[:120], tags=["model"])]
