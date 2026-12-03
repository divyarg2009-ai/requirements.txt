import base64
import getpass
import hashlib
import hmac
import json
import os


def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """Derives separate encryption and integrity keys using PBKDF2-HMAC-SHA256."""
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200_000,
        dklen=64,
    )
    return derived[:32], derived[32:]


def xor_stream(data: bytes, key: bytes, salt: bytes) -> bytes:
    """Generates a deterministic keystream from key and salt for XOR encryption."""
    out = bytearray(len(data))
    counter = 0
    pos = 0
    total = len(data)
    while pos < total:
        block = hmac.new(
            key,
            salt + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        take = min(len(block), total - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ block[i]
        pos += take
        counter += 1
    return bytes(out)


def protect_file(file_path: str, password: str) -> str:
    clean_path = file_path.strip().strip('"').strip("'")
    if not os.path.isfile(clean_path):
        raise FileNotFoundError(f"File not found: {clean_path}")

    with open(clean_path, "rb") as f:
        plain_bytes = f.read()

    salt = os.urandom(16)
    enc_key, mac_key = derive_keys(password, salt)
    cipher_bytes = xor_stream(plain_bytes, enc_key, salt)
    tag = hmac.new(mac_key, salt + cipher_bytes, hashlib.sha256).digest()

    package = {
        "salt": base64.b64encode(salt).decode("ascii"),
        "data": base64.b64encode(cipher_bytes).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }

    output_path = f"{clean_path}.protected"
    with open(output_path, "w", encoding="utf-8") as out:
        json.dump(package, out)

    return output_path


def main() -> None:
    print("=== File Protection Utility - Lock ===")
    file_path = input("Enter path to file to protect: ")
    password = getpass.getpass("Set password: ")
    confirm = getpass.getpass("Confirm password: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    if password != confirm:
        print("Error: Passwords do not match.")
        return

    try:
        saved = protect_file(file_path, password)
        print(f"Protected file created: {saved}")
    except Exception as err:
        print(f"Error: {err}")


if __name__ == "__main__":
    main()
