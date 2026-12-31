from string import ascii_lowercase as LOWER

from .caesar import shift_char

MAX_STEPS = 30


def _letter_steps(text, shifts, sign):
    lines = []
    i = 0
    for ch in text:
        if not (ch.isascii() and ch.isalpha()):
            continue
        shift = shifts[i % len(shifts)]
        out = shift_char(ch, sign * shift)
        pos = LOWER.index(ch.lower())
        raw = pos + sign * shift
        op = "+" if sign > 0 else "-"
        lines.append(f"{ch} ({pos:>2}) {op} {shift:>2} = {raw:>3} mod 26 = {raw % 26:>2} -> {out}")
        i += 1
        if i >= MAX_STEPS:
            lines.append("...")
            break
    return lines


def explain_caesar(text, shift, decrypt=False):
    head = [f"caesar: every letter moves {shift} places {'back' if decrypt else 'forward'} in the alphabet"]
    return head + _letter_steps(text, [shift], -1 if decrypt else 1)


def explain_vigenere(text, key, decrypt=False):
    key = [ch for ch in key.lower() if ch in LOWER]
    shifts = [LOWER.index(ch) for ch in key]
    if not shifts:
        raise ValueError("key must contain at least one latin letter")
    head = [
        "vigenere: caesar with a different shift for each letter, taken from the key",
        "key " + " ".join(f"{ch}={s}" for ch, s in zip(key, shifts)),
    ]
    return head + _letter_steps(text, shifts, -1 if decrypt else 1)


def explain_atbash(text):
    lines = ["atbash: a<->z, b<->y and so on, position p becomes 25 - p"]
    count = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            pos = LOWER.index(ch.lower())
            out = LOWER[25 - pos]
            lines.append(f"{ch} ({pos:>2}) -> 25 - {pos:>2} = {25 - pos:>2} -> {out.upper() if ch.isupper() else out}")
            count += 1
            if count >= MAX_STEPS:
                lines.append("...")
                break
    return lines


def explain_xor(data, key):
    if isinstance(data, str):
        data = data.encode("utf-8")
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not key:
        raise ValueError("key can't be empty")
    lines = ["xor: every byte is xor'ed with a key byte, the key repeats"]
    for i, b in enumerate(data[:MAX_STEPS]):
        k = key[i % len(key)]
        lines.append(f"{b:08b} ({chr(b)!r}) xor {k:08b} ({chr(k)!r}) = {b ^ k:08b} (0x{b ^ k:02x})")
    if len(data) > MAX_STEPS:
        lines.append("...")
    return lines
