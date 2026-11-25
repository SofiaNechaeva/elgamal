"""Транспорт ничего не знает о криптографии. Для TCP заменить реализацию интерфейса."""
from abc import ABC, abstractmethod
from queue import Queue, Empty
import urllib.request
import socket
import threading
import time


class RootGuard:
    """Один корневой процесс на хосте, обнаружение корня в broadcast-сегменте."""
    PORT = 45873
    QUERY = b'ELGAMAL-PKI-ROOT-DISCOVERY-v1'
    REPLY = b'ELGAMAL-PKI-ROOT-PRESENT-v1'

    def acquire(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.socket.bind(('', self.PORT))
            self.socket.settimeout(0.2)
            self.running = True
            self.thread = threading.Thread(target=self.respond, daemon=True)
            self.thread.start()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                probe.settimeout(0.2)
                # Собственный ответ отличается портом отправителя запроса:
                # responder исключает запросы собственного probe по адресу и порту.
                self.probe_port = None
                probe.bind(('', 0))
                self.probe_port = probe.getsockname()[1]
                probe.sendto(self.QUERY, ('255.255.255.255', self.PORT))
                deadline = time.monotonic() + 1
                while time.monotonic() < deadline:
                    try:
                        data, address = probe.recvfrom(256)
                        if data == self.REPLY:
                            raise ValueError(f'Корневой УЦ уже запущен на {address[0]}')
                    except socket.timeout:
                        continue
        except Exception:
            self.close()
            raise

    def respond(self):
        while self.running:
            try:
                data, address = self.socket.recvfrom(256)
                local_addresses = {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)} | {'127.0.0.1'}
                if address[1] == getattr(self, 'probe_port', None) and address[0] in local_addresses:
                    continue
                if data == self.QUERY:
                    self.socket.sendto(self.REPLY, address)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self):
        self.running = False
        self.socket.close()




class Transport(ABC):
    @abstractmethod
    def send(self, packet: bytes) -> None: ...

    @abstractmethod
    def receive_nowait(self) -> bytes | None: ...


class LocalTransport(Transport):
    def __init__(self):
        self.queue = Queue()

    def send(self, packet: bytes) -> None:
        self.queue.put(packet)

    def receive_nowait(self) -> bytes | None:
        try:
            return self.queue.get_nowait()
        except Empty:
            return None


class HttpTransport(Transport):
    """Прямая доставка байтов на HTTP-узел; входящие кладёт сервер."""
    def __init__(self):
        self.queue = Queue()
        self.destination = ''

    def send(self, packet: bytes) -> None:
        req = urllib.request.Request(self.destination.rstrip('/') + '/deliver', data=packet,
                                     headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=5) as response:
            response.read()

    def receive_nowait(self):
        try:
            return self.queue.get_nowait()
        except Empty:
            return None
