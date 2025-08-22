from flask import Flask, render_template, request
from base64 import b64encode, b64decode
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

app = Flask(__name__)

BLOCK_SIZE = 16  # AES block size


def encrypt_message(key, plaintext):
    key_bytes = key.encode("utf-8")
    if len(key_bytes) not in [16, 24, 32]:
        return None, None, "❌ Key must be 16/24/32 bytes long!"

    iv = get_random_bytes(BLOCK_SIZE)
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext.encode(), BLOCK_SIZE))
    return (
        b64encode(iv).decode(),
        b64encode(ciphertext).decode(),
        None
    )


def decrypt_message(key, iv, ciphertext):
    try:
        key_bytes = key.encode("utf-8")
        iv = b64decode(iv)
        ciphertext = b64decode(ciphertext)

        cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE).decode()
        return plaintext, None
    except Exception as e:
        return None, f"❌ Error: {str(e)}"


@app.route("/", methods=["GET", "POST"])
def index():
    result = {}
    if request.method == "POST":
        action = request.form["action"]
        key = request.form["key"]
        plaintext = request.form.get("plaintext")
        iv = request.form.get("iv")
        ciphertext = request.form.get("ciphertext")

        if action == "encrypt":
            iv, ciphertext, error = encrypt_message(key, plaintext)
            if error:
                result["error"] = error
            else:
                result["iv"] = iv
                result["ciphertext"] = ciphertext
                result["mode"] = "encrypt"

        elif action == "decrypt":
            plaintext, error = decrypt_message(key, iv, ciphertext)
            if error:
                result["error"] = error
            else:
                result["plaintext"] = plaintext
                result["mode"] = "decrypt"

    return render_template("index.html", result=result)


if __name__ == "__main__":
    app.run(debug=True)
