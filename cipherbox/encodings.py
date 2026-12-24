import base64
import binascii

ENCODERS = {
    "base16": base64.b16encode,
    "base32": base64.b32encode,
    "base64": base64.b64encode,
    "base85": base64.b85encode,
}

DECODERS = {
    "base16": lambda s: base64.b16decode(s, casefold=True),
    "base32": lambda s: base64.b32decode(s, casefold=True),
    "base64": lambda s: base64.b64decode(s, validate=True),
    "base85": base64.b85decode,
}

NAMES = list(ENCODERS)


def _to_bytes(data):
    return data.encode("utf-8") if isinstance(data, str) else bytes(data)


def encode(data, name):
    if name not in ENCODERS:
        raise ValueError(f"unknown encoding: {name}, try one of {', '.join(NAMES)}")
    return ENCODERS[name](_to_bytes(data)).decode("ascii")


def decode(text, name):
    if name not in DECODERS:
        raise ValueError(f"unknown encoding: {name}, try one of {', '.join(NAMES)}")
    try:
        return DECODERS[name](text.strip().encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as e:
        raise ValueError(f"not valid {name}: {e}") from None
