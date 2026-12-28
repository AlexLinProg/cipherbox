from dataclasses import dataclass

from . import analysis, atbash, encodings


@dataclass
class Guess:
    cipher: str
    key: object
    plaintext: str
    score: float
    why: str = ""


def _letter_guesses(text):
    guesses = [Guess("plain", None, text, analysis.chi_squared(text), "looks like english already")]

    plain = atbash.decrypt(text)
    guesses.append(Guess("atbash", None, plain, analysis.chi_squared(plain), "reversed alphabet"))

    shift, score, plain = analysis.crack_caesar(text)[0]
    if shift:
        guesses.append(Guess("caesar", shift, plain, score, f"best of 26 shifts is {shift}"))

    ic = analysis.index_of_coincidence(text)
    n = len(analysis.letters(text))
    # caesar and atbash keep the IC of english, vigenere flattens it
    if n >= 40 and ic < 0.055:
        key, plain = analysis.crack_vigenere(text)
        if len(key) > 1:
            why = f"IC is {ic:.3f}, lower than english {analysis.ENGLISH_IC}"
            guesses.append(Guess("vigenere", key, plain, analysis.chi_squared(plain), why))
    return guesses


def _encoding_guesses(text):
    guesses = []
    for name in encodings.NAMES:
        try:
            data = encodings.decode(text, name)
        except ValueError:
            continue
        if not data:
            continue
        score = analysis.text_score(data)
        if score != float("inf"):
            guesses.append(Guess(name, None, data.decode("ascii"), score, f"valid {name}, decodes to text"))
            continue
        # maybe it's xor'ed and then encoded, common in ctf tasks
        key, score, plain = analysis.crack_xor_byte(data)[0]
        if score != float("inf"):
            why = f"valid {name}, then single byte xor 0x{key:02x}"
            guesses.append(Guess(f"{name}+xor", key, plain.decode("ascii"), score, why))
    return guesses


def detect(text):
    """Guess how text was made. Returns list of Guess, most likely first."""
    text = text.strip()
    guesses = _encoding_guesses(text)
    if analysis.letters(text):
        guesses += _letter_guesses(text)
    guesses.sort(key=lambda g: g.score)
    return guesses
