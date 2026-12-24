from string import ascii_lowercase as LOWER, ascii_uppercase as UPPER

_TABLE = str.maketrans(LOWER + UPPER, LOWER[::-1] + UPPER[::-1])


def encrypt(text):
    return text.translate(_TABLE)


# atbash is its own inverse
decrypt = encrypt
