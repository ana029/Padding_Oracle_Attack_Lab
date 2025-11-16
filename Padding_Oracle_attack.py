from binascii import unhexlify, hexlify
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_SIZE = 16 # AES block size is 16 bytes
KEY = b"this_is_16_bytes"
# Ciphertext = IV + encrypted blocks (from check_decrypt.py success)
CIPHERTEXT_HEX = (
    "746869735f69735f31365f6279746573"
    "9404628dcdf3f003482b3b0648bd920b"
    "3f60e13e89fa6950d3340adbbbb41c12"
    "b3d1d97ef97860e9df7ec0d31d13839a"
    "e17b3be8f69921a07627021af16430e1"
)

def padding_oracle(ciphertext: bytes) -> bool:
    """Returns True if the ciphertext decrypts with valid padding, False otherwise."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        return False
    try:
        iv = ciphertext[:BLOCK_SIZE]
        ct = ciphertext[BLOCK_SIZE:]
        cipher = Cipher(algorithms.AES(KEY), modes.CBC(iv))
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(ct) + decryptor.finalize()
        unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
        unpadder.update(decrypted)
        unpadder.finalize()
        return True
    except (ValueError, TypeError):
        return False


# -----------------------------
# Task 2: split_blocks
# -----------------------------
def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    """Split data into blocks of the specified size."""
    if len(data) % block_size != 0:
        raise ValueError("Data length must be a multiple of block_size")
    return [data[i:i+block_size] for i in range(0, len(data), block_size)]


# -----------------------------
# Task 3: decrypt_block
# -----------------------------
def decrypt_block(prev_block: bytes, target_block: bytes) -> bytes:
    """
    Decrypt a single block using the padding oracle attack.
    Returns the decrypted plaintext block (i.e., intermediate XOR prev_block).
    (Actually returns the plaintext block for this block.)
    """
    if len(prev_block) != BLOCK_SIZE or len(target_block) != BLOCK_SIZE:
        raise ValueError("Blocks must be BLOCK_SIZE bytes long")

    # We'll recover the intermediate value D(C_i) in `intermediate` and then XOR with 
    # prev_block to get plaintext.
    intermediate = bytearray(BLOCK_SIZE)
    recovered_plain = bytearray(BLOCK_SIZE)

    # Work from last byte to first
    for pad_len in range(1, BLOCK_SIZE + 1):
        byte_index = BLOCK_SIZE - pad_len

        # We'll craft a modified previous block.
        modified_prev = bytearray(prev_block)  # start from original prev_block (alternatively zeros)
        # Set known tail bytes to make them equal to padding value 'pad_len'
        for j in range(1, pad_len):
            # position we already recovered: BLOCK_SIZE - j
            # We need Mprev[-j] such that resulting plaintext byte is pad_len:
            # Mprev[-j] = intermediate[-j] XOR pad_len
            modified_prev[-j] = intermediate[-j] ^ pad_len

        found = False
        # try all possible guesses for this byte
        for guess in range(256):
            # set the byte we are guessing
            modified_prev[byte_index] = guess
            test_cipher = bytes(modified_prev) + bytes(target_block)

            if padding_oracle(test_cipher):
                # If oracle returns True, then:
                # intermediate_byte = Mprev_byte XOR pad_len
                inter_byte = guess ^ pad_len
                intermediate[byte_index] = inter_byte
                # plaintext byte = intermediate XOR original prev_block byte
                recovered_plain[byte_index] = inter_byte ^ prev_block[byte_index]
                found = True
                break

        if not found:
            raise RuntimeError(f"Failed to find a valid padding for byte index {byte_index}")

    return bytes(recovered_plain)


# -----------------------------
# Task 4: padding_oracle_attack
# -----------------------------
def padding_oracle_attack(ciphertext: bytes) -> bytes:
    """Perform the padding oracle attack on the entire ciphertext (IV + blocks)."""
    blocks = split_blocks(ciphertext, BLOCK_SIZE)
    if len(blocks) < 2:
        raise ValueError("Ciphertext must contain IV + at least one block")
    iv = blocks[0]
    ct_blocks = blocks[1:]

    recovered = bytearray()
    prev = iv
    for block in ct_blocks:
        plain_block = decrypt_block(prev, block)
        recovered.extend(plain_block)
        prev = block  # shift
    return bytes(recovered)


# -----------------------------
# Task 5: unpad_and_decode
# -----------------------------
def unpad_and_decode(plaintext: bytes) -> str:
    """Attempt to unpad and decode the plaintext."""
    try:
        unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
        data = unpadder.update(plaintext) + unpadder.finalize()
    except ValueError:
        # If unpad fails, return a hex dump with a warning
        return f"[Unpad failed] Raw hex: {plaintext.hex()}"

    # Try decode as utf-8, else show repr
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return f"[Decoded bytes non-utf8] Hex: {data.hex()}"


# -----------------------------
# Main (as provided)
# -----------------------------
if __name__ == "__main__":
    try:
        ciphertext = unhexlify(CIPHERTEXT_HEX)
        print(f"[*] Ciphertext length: {len(ciphertext)} bytes")
        print(f"[*] IV: {ciphertext[:BLOCK_SIZE].hex()}")
        recovered = padding_oracle_attack(ciphertext)
        print("\n[+] Decryption complete!")
        print(f" Recovered plaintext (raw bytes): {recovered}")
        print(f" Hex: {recovered.hex()}")
        decoded = unpad_and_decode(recovered)
        print("\n Final plaintext:")
        print(decoded)
    except Exception as e:
        print(f"\n Error occurred: {e}")
