import socket
import json
import pickle
import struct
from cryptography.fernet import Fernet


def send_message(conn: socket.socket, data: bytes) -> None:
    """Envia mensagem com tamanho (4 bytes big-endian)."""
    length = struct.pack(">I", len(data))
    conn.sendall(length + data)


def recv_message(conn: socket.socket) -> bytes:
    """Recebe mensagem com tamanho."""
    raw_len = _recv_exact(conn, 4)
    if not raw_len:
        return b""
    msg_len = struct.unpack(">I", raw_len)[0]
    return _recv_exact(conn, msg_len)


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf


class TCPClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 9000):
        self.host = host
        self.port = port
        self.conn: socket.socket | None = None
        self.client_id: str | None = None
        self.fernet: Fernet | None = None

    def connect(self) -> None:
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conn.connect((self.host, self.port))
        print(f"[*] Conectado a {self.host}:{self.port}")

        raw = recv_message(self.conn)
        handshake = json.loads(raw.decode())
        self.client_id = handshake["client_id"]
        key = handshake["key"].encode()
        self.fernet = Fernet(key)

        print(f"[*] client_id recebido : {self.client_id}")
        print(f"[*] Chave recebida     : {key.decode()[:20]}...")

    def send(self, payload: dict) -> dict:
        if not self.conn or not self.fernet:
            raise RuntimeError("Cliente não conectado. Chame connect() primeiro.")

        encrypted = self.fernet.encrypt(pickle.dumps(payload))
        send_message(self.conn, encrypted)

        raw_response = recv_message(self.conn)
        if not raw_response:
            raise ConnectionError("Servidor fechou a conexão.")
        decrypted = self.fernet.decrypt(raw_response)
        return pickle.loads(decrypted)

    def close(self) -> None:
        if self.conn:
            self.conn.close()
            print("[*] Conexão encerrada.")

def demo():
    client = TCPClient()
    client.connect()

    requests = [
        {"operation": "sum",     "numbers": [10, 20, 30, 40]},
        {"operation": "reverse", "text": "Hello, World!"},
        {"operation": "echo",    "greeting": "Olá servidor!", "timestamp": 12345},
        {"operation": "unknown", "foo": "bar"},
    ]

    for req in requests:
        print(f"\n>>> Enviando (criptografado): {req}")
        response = client.send(req)
        print(f"<<< Resposta (descriptografada): {response}")

    client.close()


if __name__ == "__main__":
    demo()