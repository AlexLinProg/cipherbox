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


ENGLISH_IC = 0.066
RANDOM_IC = 1 / 26


def index_of_coincidence(text):
    """Chance that two random letters of text are the same."""
    found = letters(text)
    n = len(found)
    if n < 2:
        return 0.0
    counts = Counter(found)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def guess_key_length(text, max_len=12):
    """Returns list of (length, avg IC of columns), best first."""
    found = "".join(letters(text))
    scores = []
    for length in range(1, max_len + 1):
        columns = [found[i::length] for i in range(length)]
        if min(len(c) for c in columns) < 2:
            break
        avg = sum(index_of_coincidence(c) for c in columns) / length
        scores.append((length, avg))
    if not scores:
        return []
    # multiples of the real length score just as high, so prefer the short one
    best = max(ic for _, ic in scores)
    good = [s for s in scores if s[1] >= best * 0.9]
    rest = sorted((s for s in scores if s[1] < best * 0.9), key=lambda s: -s[1])
    return good + rest


def crack_vigenere(text, max_len=12, key_length=None):
    """Returns (key, plaintext). Needs a few hundred letters to work well."""
    from . import vigenere

    found = "".join(letters(text))
    if not found:
        raise ValueError("no latin letters to work with")
    if key_length is None:
        guesses = guess_key_length(text, max_len)
        key_length = guesses[0][0] if guesses else 1
    key = ""
    for i in range(key_length):
        column = found[i::key_length]
        shift = crack_caesar(column)[0][0]
        key += LOWER[shift]
    return key, vigenere.decrypt(text, key)


def text_score(data):
    """Score bytes as english text. Lower is better, inf if it can't be text."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return float("inf")
    bad = sum(1 for ch in text if not (ch.isprintable() or ch in "\n\r\t"))
    if bad:
        return float("inf")
    score = chi_squared(text)
    # text with almost no letters or spaces is not english either
    good = sum(1 for ch in text if ch.isalpha() or ch == " ")
    return score + (len(text) - good) * 5


def crack_xor_byte(data):
    """Try every single byte key. Returns list of (key, score, plaintext bytes), best first."""
    from .xor import xor

    results = []
    for key in range(256):
        plain = xor(data, bytes([key]))
        results.append((key, text_score(plain), plain))
    results.sort(key=lambda r: r[1])
    return results
