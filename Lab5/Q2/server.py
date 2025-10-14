import socket
import hashlib

# Define the server address and port
SERVER_HOST = '127.0.0.1'
SERVER_PORT = 65432

def compute_hash(data):
    """Compute SHA-256 hash of the data."""
    return hashlib.sha256(data.encode()).hexdigest()

def start_server():
    """Starts the server and waits for the client to connect."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((SERVER_HOST, SERVER_PORT))
        server_socket.listen(1)  # Only accept one connection at a time
        print(f"Server listening on {SERVER_HOST}:{SERVER_PORT}...")

        # Accept client connection
        client_socket, client_address = server_socket.accept()
        with client_socket:
            print(f"Connected to {client_address}")

            # Receive data from the client
            data = client_socket.recv(1024).decode()
            print(f"Received data: {data}")

            # Compute the hash of the received data
            data_hash = compute_hash(data)

            # Send the computed hash back to the client
            client_socket.sendall(data_hash.encode())

            print(f"Sent hash: {data_hash}")

if __name__ == "__main__":
    start_server()
