# Now that you have ECB and CBC working:
# Write a function to generate a random AES key; that's just 16 random bytes.
# Write a function that encrypts data under an unknown key --- that is, a function that generates a random key and encrypts under it.
# The function should look like:
# encryption_oracle(your-input)
# => [MEANINGLESS JIBBER JABBER]
# Under the hood, have the function append 5-10 bytes (count chosen randomly) before the plaintext and 5-10 bytes after the plaintext.
# Now, have the function choose to encrypt under ECB 1/2 the time, and under CBC the other half (just use random IVs each time for CBC). Use rand(2) to decide which to use.
# Detect the block cipher mode the function is using each time. You should end up with a piece of code that, pointed at a block box that might be encrypting ECB or CBC, tells you which one is happening.

import base64
import os
import random
from Crypto.Cipher import AES
from  Crypto.Util.Padding import pad


def encrypt_oracle(data: bytes) -> bytes:
    key = os.urandom(16)
    prepend = os.urandom(random.randint(5, 10))
    append = os.urandom(random.randint(5, 10))
    data = prepend + data + append
    data = pad(data, 16)
    
    if random.randint(0, 1) == 0:
        # ECB mode
        print("Using ECB mode")
        cipher = AES.new(key, AES.MODE_ECB)
        encrypted = cipher.encrypt(data)
    else:
        # CBC mode
        print("Using CBC mode")
        iv = os.urandom(16)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted = cipher.encrypt(data)
    return encrypted
    
    
def detect_mode(encrypted_data: bytes) -> str:
    blocks = [encrypted_data[i:i+16] for i in range(0, len(encrypted_data), 16)]
    if len(blocks) != len(set(blocks)):
        return "ECB"
    return "CBC"

def main():
    for i in range(10):
        data = b"A" * 64  # 64 bytes of 'A' to ensure repetition
        encrypted = encrypt_oracle(data)
        mode = detect_mode(encrypted)
        print(f"Detected mode: {mode}")
        
if __name__ == "__main__":
    main()