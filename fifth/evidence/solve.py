import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# 1. Oracle Simulation (using the key found in oracle.pyc co_consts)
_KEY = bytes.fromhex('dde5b7d786a23e85e35fe9cc2677a5e1')

def _has_valid_pkcs7_padding(data: bytes) -> bool:
    if not data:
        return False
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        return False
    return data[-pad_len:] == bytes([pad_len]) * pad_len

def oracle_query(iv: bytes, block: bytes) -> str:
    if len(iv) != 16 or len(block) != 16:
        return 'Malformed request'
    
    # Decrypt CBC block
    cipher = Cipher(algorithms.AES(_KEY), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(block) + decryptor.finalize()
    
    if _has_valid_pkcs7_padding(plaintext):
        return 'Invalid MAC'
    else:
        return 'Invalid padding'

# 2. Padding Oracle Attack Implementation
def padding_oracle_decrypt_block(block: bytes, oracle) -> bytes:
    """
    Decrypts a single 16-byte ciphertext block using the padding oracle.
    `oracle` is a function: query(iv, block) -> 'Invalid MAC' (valid pad) or 'Invalid padding' (invalid pad).
    """
    intermediate = bytearray(16)
    
    # We go from byte 15 (last) down to 0 (first)
    for j in range(15, -1, -1):
        pad_len = 16 - j
        print(f"  Decrypting byte {j}... (pad_len={pad_len})")
        
        # Prepare the modified IV (C'_{i-1})
        # For bytes after j (i.e. k > j), we set C'_{i-1}[k] = intermediate[k] ^ pad_len
        # For byte j, we will try all possible values
        # For bytes before j, we can leave them as 0
        c_prime = bytearray(16)
        for k in range(j + 1, 16):
            c_prime[k] = intermediate[k] ^ pad_len
            
        found = False
        # Try all 256 possible bytes for c_prime[j]
        for b in range(256):
            c_prime[j] = b
            res = oracle(bytes(c_prime), block)
            if res == 'Invalid MAC':
                # Double check to prevent false positives when pad_len is small (like 1)
                # and the ciphertext happens to end with some bytes that form another valid padding.
                # If we change the byte before j (i.e., j-1) and the padding is still valid,
                # then it's a real pad of length `pad_len`. If the padding becomes invalid,
                # then we hit a coincidental pad (which is longer than `pad_len`).
                if j > 0:
                    c_prime[j - 1] ^= 1 # toggle a bit in the preceding byte
                    res2 = oracle(bytes(c_prime), block)
                    c_prime[j - 1] ^= 1 # restore
                    if res2 != 'Invalid MAC':
                        # The padding validation failed when we changed the byte before.
                        # This means the padding length was actually longer than pad_len,
                        # i.e., it was a coincidental padding. Skip this b.
                        continue
                
                # Found the correct byte!
                intermediate[j] = b ^ pad_len
                found = True
                print(f"    Found intermediate[{j}] = {intermediate[j]:02x} (b={b:02x})")
                break
                
        if not found:
            raise ValueError(f"Could not find valid padding byte for position {j}!")
            
    return bytes(intermediate)

def padding_oracle_decrypt(ciphertext: bytes, iv: bytes, oracle) -> bytes:
    """
    Decrypts the entire ciphertext using the padding oracle.
    """
    blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
    plaintext = bytearray()
    
    prev_block = iv
    for idx, block in enumerate(blocks):
        print(f"Decrypting block {idx+1}/{len(blocks)}...")
        intermediate = padding_oracle_decrypt_block(block, oracle)
        # Plaintext block = intermediate ^ previous ciphertext block
        pt_block = bytes(a ^ b for a, b in zip(intermediate, prev_block))
        plaintext.extend(pt_block)
        print(f"  Decrypted plaintext block: {pt_block}")
        prev_block = block
        
    return bytes(plaintext)

def main():
    cookie_path = 'admin_cookie.bin'
    if not os.path.exists(cookie_path):
        cookie_path = os.path.join('evidence', 'admin_cookie.bin')
        
    with open(cookie_path, 'rb') as f:
        data = f.read()
        
    iv = data[:16]
    ciphertext = data[16:]
    
    print(f"Captured Cookie Length: {len(data)} bytes")
    print(f"IV: {iv.hex()}")
    print(f"Ciphertext: {ciphertext.hex()}")
    print("\nStarting Padding Oracle Attack...")
    
    decrypted_bytes = padding_oracle_decrypt(ciphertext, iv, oracle_query)
    
    print("\n--- ATTACK COMPLETED ---")
    print("Decrypted Plaintext Bytes:", decrypted_bytes)
    
    # Strip PKCS7 padding
    pad_len = decrypted_bytes[-1]
    if 1 <= pad_len <= 16 and decrypted_bytes[-pad_len:] == bytes([pad_len]) * pad_len:
        plaintext = decrypted_bytes[:-pad_len]
        print("Stripped Padding Plaintext:", plaintext.decode('utf-8'))
    else:
        print("Invalid padding in decrypted plaintext!")

if __name__ == '__main__':
    main()
