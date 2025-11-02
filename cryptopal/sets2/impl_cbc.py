# Implement CBC mode
# CBC mode is a block cipher mode that allows us to encrypt irregularly-sized messages, despite the fact that a block cipher natively only transforms individual blocks.
# In CBC mode, each ciphertext block is added to the next plaintext block before the next call to the cipher core.
# The first plaintext block, which has no associated previous ciphertext block, is added to a "fake 0th ciphertext block" called the initialization vector, or IV.
# Implement CBC mode by hand by taking the ECB function you wrote earlier, making it encrypt instead of decrypt (verify this by decrypting whatever you encrypt to test), and using your XOR function from the previous exercise to combine them.
# The file here is intelligible (somewhat) when CBC decrypted against "YELLOW SUBMARINE" with an IV of all ASCII 0 (\x00\x00\x00 &c)

# Don't cheat.
# Do not use OpenSSL's CBC code to do CBC mode, even to verify your results. What's the point of even doing this stuff if you aren't going to learn from it?

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64

def my_aes_cbc_encrypt(key: bytes, data: bytes, iv: bytes) -> bytes:
    data = pad(data, 16)
    res = b""
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        cipher = AES.new(key, mode=AES.MODE_ECB)
        if i == 0:
            # block = strxor(block, iv)
            block = bytes(a ^ b for a, b in zip(block, iv))
        else:
            block = bytes(a ^ b for a, b in zip(block, res[-16:]))
            
        res += cipher.encrypt(block)
    return res

def my_aes_cbc_decrypt(key: bytes, data: bytes, iv: bytes) -> bytes:
    res = b""
    # from first block to decrypt
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        cipher = AES.new(key, mode=AES.MODE_ECB)
        # first decrypt the block
        decrypted = cipher.decrypt(block)
        # then xor with iv or previous ciphertext block
        if i == 0:
            decrypted = bytes(a ^ b for a, b in zip(decrypted, iv))
        else:
            decrypted = bytes(a ^ b for a, b in zip(decrypted, data[i-16:i]))
        res += decrypted
    return res


def main():
    key = b"YELLOW SUBMARINE"
    iv = b"\x00" * 16
    with open("sets2/data/10.txt", "rb") as f:
        data = f.read()
    data = base64.b64decode(data)
    decrypted = my_aes_cbc_decrypt(key, data, iv)
    # cipher = AES.new(key, AES.MODE_CBC, iv)
    # decrypted = cipher.decrypt(data)
    print(decrypted)
    
if __name__ == "__main__":
    main()