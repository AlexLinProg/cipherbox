from string import ascii_lowercase as LOWER, ascii_uppercase as UPPER


def shift_char(ch, shift):
    if ch in LOWER:
        return LOWER[(LOWER.index(ch) + shift) % 26]
    if ch in UPPER:
        return UPPER[(UPPER.index(ch) + shift) % 26]
    return ch


def encrypt(text, shift):
    return "".join(shift_char(ch, shift) for ch in text)


def decrypt(text, shift):
    return encrypt(text, -shift)
