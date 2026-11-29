
import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

data_store = {}
data_lock = threading.Lock()


def handle_client(client_socket):

    reader = client_socket.makefile("rb")

    try:
        while True:

            message = reader.readline()

            if not message:
                break

            # Check line termination
            if not message.endswith(b"\n"):
                break

            message = message[:-1]

            try:
                command = message.decode("ascii")
            except UnicodeDecodeError:
                client_socket.sendall(b"ERR\n")
                continue

            # Only printable ASCII characters
            if any(ord(c) < 32 or ord(c) > 126 for c in command):
                client_socket.sendall(b"ERR\n")
                continue

            # Separate command and arguments
            cmd, separator, args = command.partition(" ")

            # PING
            if cmd == "PING" and not separator:
                response = "PONG"

            # ECHO
            elif cmd == "ECHO" and separator:
                response = args

            # SET
            elif cmd == "SET" and separator:
                key, sep, value = args.partition(" ")

                if sep and key and value:
                    with data_lock:
                        data_store[key] = value
                    response = "OK"
                else:
                    response = "ERR"

            # GET
            elif cmd == "GET" and separator:
                key = args

                if key and " " not in key:
                    with data_lock:
                        response = data_store.get(key, "NOT_FOUND")
                else:
                    response = "ERR"

            # Unknown command
            else:
                response = "ERR"

            # Send response
            client_socket.sendall(
                (response + "\n").encode("ascii")
            )

    finally:
        reader.close()
        client_socket.close()


# Create TCP server
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

server.bind((HOST, PORT))
server.listen()

print("Server listening on port 9001")

# Accept multiple clients
while True:

    client_socket, address = server.accept()

    print("Client connected:", address)

    thread = threading.Thread(
        target=handle_client,
        args=(client_socket,)
    )

    thread.start()
