"""Enigma: помощник ssh для пароля (SSH_ASKPASS). 1.39.3.

ssh запускает его, когда нужен пароль от сервера. Помощник берёт пароль у программы по локальному
соединению (127.0.0.1, одноразовый токен из переменных окружения) и печатает его ssh. Пароль никуда не пишется.
"""
import os
import socket
import sys


def main() -> int:
    try:
        port = int(os.environ.get("ENIGMA_ASKPASS_PORT", "0"))
        token = os.environ.get("ENIGMA_ASKPASS_TOKEN", "")
        if not (0 < port < 65536) or len(token) < 32:
            return 1
        with socket.create_connection(("127.0.0.1", port), timeout=600) as s:
            s.sendall(token.encode("ascii") + b"\n")
            data = b""
            while len(data) < 4096:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except (OSError, ValueError):
        return 1
    if not data:
        return 1
    # байты как есть (UTF-8): кодировка консоли Windows не должна портить пароль с не-латинскими буквами
    out = getattr(sys.stdout, "buffer", None)
    if out is None:
        return 1
    out.write(data + b"\n")
    out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
