from .caesar import shift_char


def _shifts(key):
    shifts = [ord(ch) - ord("a") for ch in key.lower() if ch.isascii() and ch.isalpha()]
    if not shifts:
        raise ValueError("key must contain at least one latin letter")
    return shifts


def _apply(text, key, sign):
    shifts = _shifts(key)
    out = []
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            out.append(shift_char(ch, sign * shifts[i % len(shifts)]))
            i += 1  # key moves only on letters
        else:
            out.append(ch)
    return "".join(out)


def encrypt(text, key):
    return _apply(text, key, 1)


def decrypt(text, key):
    return _apply(text, key, -1)
