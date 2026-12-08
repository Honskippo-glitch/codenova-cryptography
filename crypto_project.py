import argparse
import getpass
import hashlib
import hmac
import secrets
import sys

ALGOS = ("SHA256", "SHA512")

def hash_text(text, algo):
    return hashlib.new(algo, text.encode()).hexdigest()


def hash_file(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def derive_key(password, salt, iterations, algo="sha256", length=32):
    return hashlib.pbkdf2_hmac(algo, password.encode(), salt, iterations, length)


def make_hmac(key, message, algo):
    return hmac.new(key, message, getattr(hashlib, algo)).hexdigest()


def verify_hmac(key, message, algo, expected):
    actual = make_hmac(key, message, algo).encode()
    return hmac.compare_digest(actual, expected.strip().lower().encode())


def verify_checksum(actual, expected):
    return hmac.compare_digest(actual.lower().encode(), expected.strip().lower().encode())



def main():
    p = argparse.ArgumentParser(prog="cryptool")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("hash")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--text")
    g.add_argument("--file")
    s.add_argument("--algo", choices=ALGOS, default="sha256")

    s = sub.add_parser("pbkdf2")
    s.add_argument("--password")
    s.add_argument("--salt")
    s.add_argument("--iterations", type=int, default=600_000)
    s.add_argument("--algo", choices=ALGOS, default="sha256")

    s = sub.add_parser("hmac")
    s.add_argument("--text", required=True)
    s.add_argument("--key")
    s.add_argument("--algo", choices=ALGOS, default="sha256")

    s = sub.add_parser("verify-hmac")
    s.add_argument("--text", required=True)
    s.add_argument("--key")
    s.add_argument("--mac", required=True)
    s.add_argument("--algo", choices=ALGOS, default="sha256")

    s = sub.add_parser("verify-hash")
    s.add_argument("--file", required=True)
    s.add_argument("--expected", required=True)
    s.add_argument("--algo", choices=ALGOS)

    a = p.parse_args()

    if a.command == "hash":
        print(hash_file(a.file, a.algo) if a.file else hash_text(a.text, a.algo))

    elif a.command == "pbkdf2":
        pw = a.password or getpass.getpass("Password: ")
        salt = bytes.fromhex(a.salt) if a.salt else secrets.token_bytes(16)
        key = derive_key(pw, salt, a.iterations, a.algo)
        print("salt:", salt.hex())
        print("key :", key.hex())

    elif a.command == "hmac":
        key = (a.key or getpass.getpass("Key: ")).encode()
        print(make_hmac(key, a.text.encode(), a.algo))

    elif a.command == "verify-hmac":
        key = (a.key or getpass.getpass("Key: ")).encode()
        ok = verify_hmac(key, a.text.encode(), a.algo, a.mac)
        print("VALID" if ok else "INVALID")
        sys.exit(0 if ok else 1)

    elif a.command == "verify-hash":
        expected = a.expected.strip().split()[0].lower()
        algo = a.algo or {64: "sha256", 128: "sha512"}.get(len(expected))
        if not algo:
            sys.exit("cannot detect algorithm; use --algo")
        ok = verify_checksum(hash_file(a.file, algo), expected)
        print("MATCH: file is intact" if ok else "MISMATCH: file is corrupted or modified")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

 
