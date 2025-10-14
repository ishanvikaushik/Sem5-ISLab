import socket
import hashlib

# Define the server address and port (same as the server)
SERVER_HOST = '127.0.0.1'
SERVER_PORT = 65432

def compute_hash(data):
    """Compute SHA-256 hash of the data."""
    return hashlib.sha256(data.encode()).hexdigest()

def start_client():
    """Starts the client and communicates with the server."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.connect((SERVER_HOST, SERVER_PORT))

        # Data to be sent to the server
        message = input("Enter a message:")
        print(f"Sending message: {message}")

        # Send the data to the server
        client_socket.sendall(message.encode())

        # Receive the hash value from the server
        received_hash = client_socket.recv(1024).decode()
        print(f"Received hash from server: {received_hash}")

        # Compute the local hash of the message
        local_hash = compute_hash(message)
        print(f"Local hash: {local_hash}")

        # Verify if the hash received from the server matches the local hash
        if received_hash == local_hash:
            print("Data integrity verified: Hashes match!")
        else:
            print("Data integrity failed: Hashes do not match!")

if __name__ == "__main__":
    start_client()
