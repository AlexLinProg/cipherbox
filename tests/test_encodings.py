import pytest

from cipherbox import encodings


@pytest.mark.parametrize("name", encodings.NAMES)
def test_roundtrip(name):
    text = "hello world, 123"
    assert encodings.decode(encodings.encode(text, name), name) == text.encode()


def test_known_values():
    assert encodings.encode("hi", "base64") == "aGk="
    assert encodings.encode("hi", "base16") == "6869"
    assert encodings.decode("6869", "base16") == b"hi"


def test_bad_input():
    with pytest.raises(ValueError):
        encodings.decode("not base64!!", "base64")
    with pytest.raises(ValueError):
        encodings.encode("x", "base100")
