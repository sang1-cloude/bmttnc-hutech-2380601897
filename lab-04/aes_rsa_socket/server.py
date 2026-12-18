from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import socket
import threading

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server_socket.bind(('localhost', 12345))
server_socket.listen(5)

print("Server is running on localhost:12345")
server_key = RSA.generate(2048)
clients = []
lock = threading.Lock()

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
def handle_client(client_socket, client_address):
    print(f"Connected with {client_address}")

    try:
        send_data(
            client_socket,
            server_key.publickey().export_key(format='PEM')
        )

        client_received_key = RSA.import_key(
            receive_data(client_socket)
        )

        aes_key = get_random_bytes(16)

        cipher_rsa = PKCS1_OAEP.new(client_received_key)
        encrypted_aes_key = cipher_rsa.encrypt(aes_key)

        send_data(client_socket, encrypted_aes_key)

        with lock:
            clients.append((client_socket, aes_key))

        while True:
            encrypted_message = receive_data(client_socket)

            # Decrypt message
            decrypted_message = decrypt_message(
                aes_key,
                encrypted_message
            )

            print(
                f"Received from {client_address}: "
                f"{decrypted_message}"
            )

            if decrypted_message == "exit":
                break

            with lock:
                for client, key in clients:
                    if client != client_socket:
                        try:
                            encrypted = encrypt_message(
                                key,
                                decrypted_message
                            )
                            send_data(client, encrypted)

                        except OSError:
                            continue
    except (OSError, ValueError, TypeError) as e:
        print(f"Error: {e}")
    finally:
        with lock:
            for item in clients.copy():
                if item[0] == client_socket:
                    clients.remove(item)
        client_socket.close()
        print(f"Connection with {client_address} closed")

while True:
    client_socket, client_address = server_socket.accept()

    client_thread = threading.Thread(
        target=handle_client,
        args=(client_socket, client_address),
        daemon=True
    )

    client_thread.start()