import socket

for message in ["Hej Computer B", "", "X"*300]:
    try:
        with socket.create_connection(
            ("10.77.0.20", 9000), timeout=5
        ) as s:
            s.sendall((message + "\n").encode())
            print("Klient:", repr(message[:40]))
            print("Server:", s.makefile().readline().strip())
    except OSError as e:
        print("Netværksfejl:", e)
