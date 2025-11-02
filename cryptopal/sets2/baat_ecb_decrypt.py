# Byte at a time ECB decryption (Harder)

import base64
import os
import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

def encrypt_oracle(key: bytes, data: bytes) -> bytes:
    # should i preserve this?
    # prepend = os.urandom(random.randint(5, 10))
    # append = os.urandom(random.randint(5, 10))
    # data = prepend + data + append
    
    magic_str = b"Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkgaGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBqdXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUgYnkK"
    data += base64.b64decode(magic_str)
    data = pad(data, 16)
    # ECB mode
    cipher = AES.new(key, AES.MODE_ECB)
    encrypted = cipher.encrypt(data)
    return encrypted

def detect_mode(encrypted_data: bytes, keysize: int) -> bool:
    blocks = [encrypted_data[i : i+keysize] for i in range(0, len(encrypted_data), keysize)]
    if len(blocks) != len(set(blocks)):
        return True
    return False


def attack_pad(data: bytes, block_size: int) -> bytes:
    padding_len = (block_size - ((len(data) + 1) % block_size)) % block_size
    # print("padding_len:", padding_len)
    return b'A' * padding_len

def main():
    key = os.urandom(16) # global key
    
    # step 1: change input length to detect block size
    block_sizes = 0
    prev_len = 0
    for i in range(1, 65):
        data = b"B" * i
        encrypted_test = encrypt_oracle(key, data)
        if i == 1:
            prev_len = len(encrypted_test)
            continue
        else:
            if len(encrypted_test) > prev_len:
                block_sizes = len(encrypted_test) - prev_len
                break
            
    print(f"Possible block sizes: {block_sizes}")
    
    # step 2: detect ECB
    if detect_mode(encrypt_oracle(key, b"A" * 64), 16):
        print("Detected ECB mode successfully")
    else:
        print("Detected failed")
        return
    
    # step 3: byte at a time decryption
    
    # Let's findout the first character of the unknown string
    # poc_data = encrypt_oracle(key, b"A" * (block_sizes - 1))
    # for c in range(256):
    #     attack_data = b"A" * (block_sizes - 1) + bytes([c])
    #     attack_encrypted = encrypt_oracle(key, attack_data)
    #     if poc_data[:block_sizes] == attack_encrypted[:block_sizes]:
    #         print(f"Found first byte: {bytes([c])}")
    
    idx = 0
    # find the idxth byte of the unknown string
    known_bytes = b""
    while True:
        padding_data = attack_pad(known_bytes, block_sizes)

        # idx-th byte is in block index = idx // block_size
        block_num = (idx) // block_sizes
        poc_data = encrypt_oracle(key, padding_data)[block_num * 16 : (block_num + 1) * 16]
        found = False
        for c in range(256):
            attack_data = (padding_data + known_bytes)[-15:] + bytes([c])
            # print(f"attack_data: {attack_data}")
            attack_poc = encrypt_oracle(key, attack_data)[0:16]
            
            if attack_poc == poc_data:
                known_bytes += bytes([c])
                found = True
                break
                
        if not found:
            print("No more bytes found, ending.")
            break

        idx += 1
       
    print(f"finally idx is {idx}") 
    print(known_bytes.decode(errors='ignore'))

    
if __name__ == "__main__":
    main()
