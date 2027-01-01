import argparse
import sys

from . import analysis, atbash, caesar, encodings, explain, vigenere, xor
from .detect import detect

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


def cmd_crack(args):
    if args.cipher == "caesar":
        results = analysis.crack_caesar(args.text)
        if args.verbose:
            print("shift  chi-squared  text")
            for shift, score, plain in results[:5]:
                print(f"{shift:>5}  {score:>11.1f}  {plain[:40]}")
            print()
        shift, _, plain = results[0]
        print(f"shift: {shift}")
        print(plain)
    elif args.cipher == "vigenere":
        if args.verbose:
            print("key length  avg IC")
            for length, ic in analysis.guess_key_length(args.text)[:5]:
                print(f"{length:>10}  {ic:.4f}")
            print(f"(english is about {analysis.ENGLISH_IC}, random letters {analysis.RANDOM_IC:.3f})")
            print()
        key, plain = analysis.crack_vigenere(args.text)
        print(f"key: {key}")
        print(plain)
    elif args.cipher == "xor":
        data = bytes.fromhex(args.text)
        results = analysis.crack_xor_byte(data)
        if args.verbose:
            print(" key  score  text")
            for key, score, plain in results[:5]:
                shown = plain.decode("latin-1")[:40] if score != float("inf") else "(not text)"
                print(f"0x{key:02x}  {score:>5.0f}  {shown!r}")
            print()
        key, score, plain = results[0]
        if score == float("inf"):
            raise ValueError("no single byte key gives readable text")
        print(f"key: 0x{key:02x}")
        print(plain.decode("ascii"))


def cmd_detect(args):
    guesses = detect(args.text)
    if not guesses:
        raise ValueError("no idea what this is")
    for i, g in enumerate(guesses[: args.top], 1):
        key = f" key={g.key}" if g.key is not None else ""
        print(f"{i}. {g.cipher}{key}  score {g.score:.1f}  ({g.why})")
        print(f"   {g.plaintext[:70]}")


def cmd_explain(args):
    if args.cipher == "caesar":
        lines = explain.explain_caesar(args.text, int(args.key or 3), args.decrypt)
    elif args.cipher == "vigenere":
        if not args.key:
            raise ValueError("vigenere needs --key")
        lines = explain.explain_vigenere(args.text, args.key, args.decrypt)
    elif args.cipher == "atbash":
        lines = explain.explain_atbash(args.text)
    else:
        if not args.key:
            raise ValueError("xor needs --key")
        data = bytes.fromhex(args.text) if args.decrypt else args.text
        lines = explain.explain_xor(data, args.key)
    print("\n".join(lines))
    print()
    print("result:", run_cipher(args.cipher, args.text, args.key, args.decrypt))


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

    p = sub.add_parser("crack", help="find the key without knowing it")
    p.add_argument("cipher", choices=["caesar", "vigenere", "xor"])
    p.add_argument("text", help="for xor give hex")
    p.add_argument("-v", "--verbose", action="store_true", help="show how the key was found")
    p.set_defaults(func=cmd_crack)

    p = sub.add_parser("detect", help="guess the cipher or encoding")
    p.add_argument("text")
    p.add_argument("-n", "--top", type=int, default=3, help="how many guesses to show")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("explain", help="show every step of encryption")
    p.add_argument("cipher", choices=CIPHERS)
    p.add_argument("text")
    p.add_argument("-k", "--key")
    p.add_argument("-d", "--decrypt", action="store_true", help="explain decryption instead")
    p.set_defaults(func=cmd_explain)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    # "-" means read text from stdin, handy for files and pipes
    if getattr(args, "text", None) == "-":
        args.text = sys.stdin.read().rstrip("\n")
    try:
        args.func(args)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
