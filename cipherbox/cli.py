import argparse
import sys

from . import atbash, caesar, encodings, vigenere, xor

CIPHERS = ["caesar", "atbash", "vigenere", "xor"]


def run_cipher(name, text, key, decrypt=False):
    if name == "caesar":
        shift = int(key or 3)
        return caesar.decrypt(text, shift) if decrypt else caesar.encrypt(text, shift)
    if name == "atbash":
        return atbash.encrypt(text)
    if name == "vigenere":
        if not key:
            raise ValueError("vigenere needs --key")
        return vigenere.decrypt(text, key) if decrypt else vigenere.encrypt(text, key)
    if name == "xor":
        if not key:
            raise ValueError("xor needs --key")
        # ciphertext goes around as hex, so it can be copied in a terminal
        if decrypt:
            return xor.xor(bytes.fromhex(text), key).decode("utf-8", "replace")
        return xor.xor(text, key).hex()
    raise ValueError(f"unknown cipher: {name}")


def cmd_encrypt(args):
    print(run_cipher(args.cipher, args.text, args.key))


def cmd_decrypt(args):
    print(run_cipher(args.cipher, args.text, args.key, decrypt=True))


def cmd_encode(args):
    print(encodings.encode(args.text, args.encoding))


def cmd_decode(args):
    print(encodings.decode(args.text, args.encoding).decode("utf-8", "replace"))


def build_parser():
    parser = argparse.ArgumentParser(prog="cipherbox", description="classic ciphers and encodings")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, func in [("encrypt", cmd_encrypt), ("decrypt", cmd_decrypt)]:
        p = sub.add_parser(name, help=f"{name} text")
        p.add_argument("cipher", choices=CIPHERS)
        p.add_argument("text")
        p.add_argument("-k", "--key", help="shift for caesar, word for vigenere and xor")
        p.set_defaults(func=func)

    for name, func in [("encode", cmd_encode), ("decode", cmd_decode)]:
        p = sub.add_parser(name, help=f"{name} base16/32/64/85")
        p.add_argument("encoding", choices=encodings.NAMES)
        p.add_argument("text")
        p.set_defaults(func=func)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
