def _to_bytes(data):
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def xor(data, key):
    data = _to_bytes(data)
    key = _to_bytes(key)
    if not key:
        raise ValueError("key can't be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


# same operation both ways
encrypt = decrypt = xor
