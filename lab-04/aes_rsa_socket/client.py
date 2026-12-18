from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
import socket
import threading

def send_data(sock, data):
    sock.sendall(len(data).to_bytes(4, 'big') + data)
def receive_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)
    return bytes(data)
def receive_data(sock):
    size = int.from_bytes(receive_exact(sock, 4), 'big')
    if not 0 < size <= 1048576:
        raise ValueError("Invalid data size")
    return receive_exact(sock, size)

client_socket = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

client_socket.connect(('localhost', 12345))
client_key = RSA.generate(2048)
server_public_key = RSA.import_key(
    receive_data(client_socket)
)
send_data(
    client_socket,
    client_key.publickey().export_key(format='PEM')
)
encrypted_aes_key = receive_data(client_socket)

cipher_rsa = PKCS1_OAEP.new(client_key)
aes_key = cipher_rsa.decrypt(encrypted_aes_key)

print("Connected to server successfully!")
def encrypt_message(key, message):
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(
        pad(message.encode(), AES.block_size)
    )

    return cipher.iv + ciphertext
def decrypt_message(key, encrypted_message):
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(
        cipher.decrypt(ciphertext),
        AES.block_size
    )
    return decrypted_message.decode()

def receive_messages():
    while True:
        try:
            encrypted_message = receive_data(client_socket)
            decrypted_message = decrypt_message(
                aes_key,
                encrypted_message
            )
            print("\nReceived:", decrypted_message)
        except (OSError, ValueError):
            break
receive_thread = threading.Thread(
    target=receive_messages,
    daemon=True
)
receive_thread.start()
try:
    while True:
        message = input("Enter message ('exit' to quit): ")
        encrypted_message = encrypt_message(
            aes_key,
            message
        )
        send_data(client_socket, encrypted_message)
        if message == "exit":
            break
except (KeyboardInterrupt, OSError, EOFError):
    print("Disconnected from server")
finally:
    client_socket.close()