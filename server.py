import socket
import threading
import json
import uuid
import pickle
import struct
from cryptography.fernet import Fernet


client_keys: dict[str, bytes] = {}


def send_message(conn: socket.socket, data: bytes) -> None:
    """Envia uma mensagem prefixada com seu tamanho (4 bytes)."""
    length = struct.pack(">I", len(data))
    conn.sendall(length + data)


def recv_message(conn: socket.socket) -> bytes:
    """Recebe uma mensagem prefixada com tamanho."""
    raw_len = _recv_exact(conn, 4)
    if not raw_len:
        return b""
    msg_len = struct.unpack(">I", raw_len)[0]
    return _recv_exact(conn, msg_len)


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    """Lê exatamente n bytes do socket."""
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf


def process_data(payload: dict) -> dict:
    """Processa o dicionário recebido e retorna uma resposta."""
    operation = payload.get("operation", "unknown")

    if operation == "sum":
        numbers = payload.get("numbers", [])
        result = sum(numbers)
        return {"status": "ok", "operation": operation, "result": result}

    elif operation == "reverse":
        text = payload.get("text", "")
        return {"status": "ok", "operation": operation, "result": text[::-1]}

    elif operation == "echo":
        return {"status": "ok", "operation": operation, "result": payload}

    else:
        return {"status": "error", "message": f"Operação desconhecida: {operation}"}


def handle_client(conn: socket.socket, addr: tuple) -> None:
    """Thread dedicada a cada cliente."""
    client_id = str(uuid.uuid4())
    print(f"[+] Novo cliente conectado: {addr}  |  ID: {client_id}")

    try:
        key = Fernet.generate_key()
        client_keys[client_id] = key
        fernet = Fernet(key)

        handshake = json.dumps({
            "client_id": client_id,
            "key": key.decode()          
        }).encode()
        send_message(conn, handshake)
        print(f"    Chave enviada para {client_id[:8]}...")

        while True:
            raw = recv_message(conn)
            if not raw:
                print(f"[-] Cliente {client_id[:8]} desconectado.")
                break

            decrypted = fernet.decrypt(raw)
            payload: dict = pickle.loads(decrypted)
            print(f"    [{client_id[:8]}] Recebido: {payload}")

            response = process_data(payload)
            response["client_id"] = client_id

            encrypted_response = fernet.encrypt(pickle.dumps(response))
            send_message(conn, encrypted_response)
            print(f"    [{client_id[:8]}] Respondido: {response}")

    except Exception as e:
        print(f"[!] Erro com cliente {client_id[:8]}: {e}")
    finally:
        client_keys.pop(client_id, None)
        conn.close()


def start_server(host: str = "127.0.0.1", port: int = 9000) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(10)
    print(f"[*] Servidor escutando em {host}:{port}")

    try:
        while True:
            conn, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[*] Servidor encerrado.")
    finally:
        server.close()


if __name__ == "__main__":
    start_server()