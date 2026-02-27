import random


def otp_xor(data, key):
    if len(key) < len(data):
        raise ValueError("Key length should be equal to message length")
    return bytes(d ^ k for d, k in zip(data, key))


def prg_bytes(seed, n):
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(n))


def otpxprg_enc(plaintext, seed):
    data = plaintext.encode("utf-8")
    key = prg_bytes(seed, len(data))
    ciphertext = otp_xor(data, key)
    return ciphertext, key


def otpxprg_decr(ciphertext: bytes, seed: int) -> str:
    key = prg_bytes(seed, len(ciphertext))
    plaintext_bytes = otp_xor(ciphertext, key)
    return plaintext_bytes.decode("utf-8")




message = "Message for test"
seed = 20252026

cipher, key = otpxprg_enc(message, seed)
recovered = otpxprg_decr(cipher, seed)

print("Message:", message)
print("Seed:", seed)
print("Key (hex):", key.hex()) 
print("Cipher (hex):", cipher.hex())
print("Recovered:", recovered)