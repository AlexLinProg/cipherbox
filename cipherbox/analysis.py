from collections import Counter
from string import ascii_lowercase as LOWER

# letter frequencies of english text, in percent
ENGLISH = {
    "a": 8.17, "b": 1.49, "c": 2.78, "d": 4.25, "e": 12.70, "f": 2.23,
    "g": 2.02, "h": 6.09, "i": 6.97, "j": 0.15, "k": 0.77, "l": 4.03,
    "m": 2.41, "n": 6.75, "o": 7.51, "p": 1.93, "q": 0.10, "r": 5.99,
    "s": 6.33, "t": 9.06, "u": 2.76, "v": 0.98, "w": 2.36, "x": 0.15,
    "y": 1.97, "z": 0.07,
}


def letters(text):
    return [ch for ch in text.lower() if ch in LOWER]


def frequencies(text):
    """Letter -> percent of all latin letters in text."""
    found = letters(text)
    if not found:
        return {ch: 0.0 for ch in LOWER}
    counts = Counter(found)
    return {ch: counts[ch] * 100 / len(found) for ch in LOWER}


def chi_squared(text):
    """How far text is from english. Lower is closer."""
    found = letters(text)
    n = len(found)
    if n == 0:
        return float("inf")
    counts = Counter(found)
    score = 0.0
    for ch in LOWER:
        expected = ENGLISH[ch] * n / 100
        score += (counts[ch] - expected) ** 2 / expected
    return score


def crack_caesar(text):
    """Try all 26 shifts. Returns list of (shift, score, plaintext), best first."""
    from . import caesar

    results = []
    for shift in range(26):
        plain = caesar.decrypt(text, shift)
        results.append((shift, chi_squared(plain), plain))
    results.sort(key=lambda r: r[1])
    return results
