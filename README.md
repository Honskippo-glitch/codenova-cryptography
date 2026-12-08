# CryptoTool

A command-line cryptography utility written in Python, using only the standard library. It was built to demonstrate how secure hashing, key derivation, message authentication and file integrity checks work in practice.

## Features
 
- **Hashing:** SHA-256 and SHA-512 digests for text strings and files (large files are read in chunks).
- **Key derivation:** PBKDF2-HMAC with a configurable salt and iteration count.
- **HMAC:** generate a tag for a message with a shared secret, then verify that the message is authentic and unmodified.
- **Checksum verification:** compare a file's hash against a known checksum to detect corruption or tampering.

## Requirements

- Python 3.8 or newer
- No third-party packages

## Getting started

```bash
git clone https://github.com/Honskippo-glitch/codenova-cryptography.git
cd codenova-cryptography
python crypto_project.py --help
```

On Windows, if `python` opens the Microsoft Store, use `py` instead. On macOS and Linux, use `python3`.

## Usage

### 1. Hash text or a file

```bash
python crypto_project.py hash --text "hello"
python crypto_project.py hash --file myfile.zip
python crypto_project.py hash --file myfile.zip --algo sha512
```

Test vector: the SHA-256 hash of `abc` is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

### 2. Derive a key with PBKDF2

```bash
python crypto_project.py pbkdf2 --password secret --salt 00ff00ff00ff00ff --iterations 100000
python crypto_project.py pbkdf2 --password secret --algo sha512
```

- `--salt` is given as hexadecimal. If you leave it out, a random 16-byte salt is generated and displayed.
- `--iterations` defaults to 600,000. Higher values make each guess slower for an attacker.
- If you omit `--password`, you are prompted and the input is hidden.
- The same password, salt and iteration count always produce the same key.

### 3. Generate and verify an HMAC

```bash
python crypto_project.py hmac --text "hello" --key mykey
python crypto_project.py verify-hmac --text "hello" --key mykey --mac $mac = python crypto_project.py hmac --text "hello" --key mykey
```

Replace `1b1cae65399ee1064e57646393f7bb035f4fe60b5413509d73ffce40cd79a535` with the tag printed by the first command. The second command prints `VALID` when the message and key match the tag, and `INVALID` if the message was changed or the key is wrong.

If you leave out `--key`, you are prompted for it without the key being echoed. This keeps secrets out of your shell history.

### 4. Verify a file against a known checksum

```bash
python crypto_project.py hash --file myfile.zip
python crypto_project.py verify-hash --file myfile.zip --expected a3e2a18b4839d2ca949229ae11525c1a9d159461094bb2272e2a4e60b82e8827
```

The tool detects the algorithm from the checksum length (64 hex characters for SHA-256, 128 for SHA-512), or you can force it with `--algo`. It prints `MATCH` if the file is intact and `MISMATCH` if it is corrupted or was modified.

## Exit codes

The verification commands return `0` on success and `1` on failure, so they can be used in scripts and automation.

## How it works

| Concept | Purpose | Implementation |
|---|---|---|
| Hash | Fixed-size fingerprint of data; any change alters it completely | `hashlib` |
| Salt | Random value that makes identical passwords produce different results | `secrets.token_bytes` |
| PBKDF2 | Deliberately slow key derivation to resist brute-force guessing | `hashlib.pbkdf2_hmac` |
| HMAC | Proves a message came from someone holding the key and was not altered | `hmac.new` |
| Constant-time compare | Prevents timing attacks when checking secrets and tags | `hmac.compare_digest` |

## Security notes

- Salts come from the operating system's secure random generator through `secrets`, never from `random`.
- Tags and checksums are compared with `hmac.compare_digest`, not `==`.
- Prefer the hidden prompt over `--key` and `--password` on the command line, because command-line values can be stored in shell history.
- A plain hash proves integrity only. It does not prove who created the data. Use an HMAC when you need authenticity.
- SHA-256 on its own is too fast for storing passwords. Use PBKDF2 (as here), bcrypt or Argon2id.
- This project is for learning. For production systems, use a reviewed security library and follow current guidance.

## Project structure

```
codenova-cryptography/
├── crypto_project.py              # the command-line utility
├── crypto_from_scratch.py   # optional: SHA-2, HMAC and PBKDF2 implemented by hand for learning
├── README.md
├── .gitignore
└── LICENSE
```

`crypto_from_scratch.py` contains pure-Python versions of the algorithms and a self-test that checks them against Python's standard library. Run it with `python crypto_from_scratch.py`. It is slow and meant for study only.

## What I learned

- How hash functions, salts and key derivation protect stored passwords.
- Why HMAC is safer than hashing a key and a message together.
- Why secrets must be compared in constant time.
- How file checksums detect corruption and tampering.

## Author

Solomon ([Honskippo-glitch](https://github.com/Honskippo-glitch))

## License

MIT
