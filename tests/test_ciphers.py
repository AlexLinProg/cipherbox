import pytest

from cipherbox import atbash, caesar, vigenere, xor


def test_caesar_known():
    assert caesar.encrypt("Hello, World!", 3) == "Khoor, Zruog!"
    assert caesar.decrypt("Khoor, Zruog!", 3) == "Hello, World!"


def test_caesar_wraps_and_big_shift():
    assert caesar.encrypt("xyz", 3) == "abc"
    assert caesar.encrypt("abc", 29) == caesar.encrypt("abc", 3)
    assert caesar.encrypt("abc", -1) == "zab"


def test_caesar_keeps_other_chars():
    assert caesar.encrypt("123 привет!", 5) == "123 привет!"


def test_atbash():
    assert atbash.encrypt("abcxyz") == "zyxcba"
    assert atbash.encrypt("Hello") == "Svool"
    assert atbash.decrypt(atbash.encrypt("Some Text 42")) == "Some Text 42"


def test_vigenere_classic_example():
    assert vigenere.encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
    assert vigenere.decrypt("LXFOPVEFRNHR", "lemon") == "ATTACKATDAWN"


def test_vigenere_skips_spaces_in_key_position():
    assert vigenere.encrypt("AT TACK", "lemon") == "LX FOPV"


def test_vigenere_bad_key():
    with pytest.raises(ValueError):
        vigenere.encrypt("text", "123")


def test_xor_roundtrip():
    data = xor.xor("secret message", "key")
    assert data != b"secret message"
    assert xor.xor(data, "key") == b"secret message"


def test_xor_empty_key():
    with pytest.raises(ValueError):
        xor.xor("abc", b"")
