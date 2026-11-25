"""Серверная логика сетевого учебного режима."""
import hashlib
import json
import threading
import time
import urllib.request
from dataclasses import asdict
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from crypto.elgamal import make_keys, sign, verify, modexp, PublicKey, PrivateKey, Signature
from crypto import number_provider as numbers
from communication.transport import HttpTransport, RootGuard


def random_hex(byte_count):
    return format(numbers.random_integer(0, (1 << (8 * byte_count)) - 1), f'0{2 * byte_count}x')


def packed(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def signed(body, private):
    signature, _ = sign(packed(body), private)
    return {'body': body, 'signature': asdict(signature)}


def checked(packet, public):
    if not verify(packed(packet['body']), Signature(**packet['signature']), PublicKey(**public))[0]:
        raise ValueError('Подпись не прошла проверку')
    return packet['body']


def request(url, path, body=None):
    req = urllib.request.Request(url.rstrip('/') + path, data=packed(body) if body is not None else None,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=5) as response:
        return json.load(response)


class Node:
    def __init__(self, name, role, storage=None):
        self.name, self.role = name, role
        base = Path(storage) if storage is not None else Path(__file__).resolve().parent / 'network_data'
        self.state_file = base / (hashlib.sha256(packed([role, name])).hexdigest() + '.json')
        self.lock = threading.RLock()
        self.public = self.private = None
        self.chain, self.registry, self.messages = [], {}, []
        self.trusted_root = None
        self.transport = HttpTransport()
        self.parent_url = ''
        self.ca_urls = {}
        self.revoked = []
        if self.state_file.exists():
            state = json.loads(self.state_file.read_text(encoding='utf-8'))
            self.public, self.private = PublicKey(**state['public']), PrivateKey(**state['private'])
            if (self.private.p, self.private.A, self.private.y) != (self.public.p, self.public.A, self.public.y) or modexp(self.private.A, self.private.xi, self.private.p) != self.public.y:
                raise ValueError('Сохранённые ключи повреждены')
            self.chain, self.registry = state['chain'], state['registry']
            self.trusted_root = state.get('trusted_root')
            self.parent_url = state.get('parent_url', '')
            self.ca_urls = state.get('ca_urls', {})
            self.revoked = state.get('revoked', [])

    def save(self):
        with self.lock:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.state_file.with_suffix('.tmp')
            temporary.write_bytes(packed({'public': asdict(self.public), 'private': asdict(self.private),
                                         'chain': self.chain, 'registry': self.registry,
                                         'trusted_root': self.trusted_root,
                                         'parent_url': self.parent_url, 'ca_urls': self.ca_urls,
                                         'revoked': self.revoked}))
            temporary.replace(self.state_file)

    def certificate_id(self, certificate):
        return hashlib.sha256(packed(certificate)).hexdigest()

    def revoke(self, name):
        with self.lock:
            chain = self.registry.get(name)
            if chain is None or chain[-1]['body']['issuer'] != self.name:
                raise ValueError('Этот узел не выдавал указанный сертификат')
            self.revoked.append(self.certificate_id(chain[-1]))
            del self.registry[name]
            self.ca_urls.pop(name, None)
            self.save()

    def check_status(self, chain):
        self.validate(chain)
        if self.role == 'root':
            if len(chain) < 2 or self.registry.get(chain[1]['body']['subject']) != chain[:2]:
                raise ValueError('Сертификат УЦ отозван или заменён')
            if len(chain) == 3:
                ca_name = chain[1]['body']['subject']
                result = request(self.ca_urls[ca_name], '/status', {'chain': chain})
                body = checked(result, chain[1]['body']['public'])
                if body != {'active': True, 'certificate': self.certificate_id(chain[-1])}:
                    raise ValueError('Неверный ответ статуса')
        elif self.role == 'ca':
            if len(chain) != 3 or chain[:2] != self.chain or self.registry.get(chain[-1]['body']['subject']) != chain:
                raise ValueError('Сертификат пользователя отозван или заменён')
        else:
            raise ValueError('Проверка статуса доступна только центрам')
        if any(self.certificate_id(c) in self.revoked for c in chain):
            raise ValueError('Сертификат отозван')

    def replace_compromised_key(self, bits=32, selected_p=None):
        public, private, log = make_keys(bits=bits, selected_p=selected_p)
        with self.lock:
            self.public, self.private = public, private
            self.chain, self.registry, self.messages = [], {}, []
            if self.role == 'root':
                self.chain = [self.certificate(self.name, self.role, asdict(public))]
            self.save()
        return log

    def certificate(self, name, role, public):
        return signed({'subject': name, 'role': role, 'issuer': self.name,
                       'public': public, 'expires': int(time.time()) + 86400}, self.private)

    def validate(self, chain):
        if not self.chain or not 1 <= len(chain) <= 3 or chain[0] != self.chain[0]:
            raise ValueError('Недоверенная цепочка')
        for index, cert in enumerate(chain):
            body = cert['body']
            parent = chain[max(0, index - 1)]['body']
            checked(cert, parent['public'])
            if body['role'] != ['root', 'ca', 'user'][index] or body['issuer'] != parent['subject'] or body['expires'] < time.time():
                raise ValueError('Неверный или просроченный сертификат')
        return chain[-1]['body']

    def handle(self, path, data):
        with self.lock:
            if path == '/status':
                self.check_status(data['chain'])
                return signed({'active': True, 'certificate': self.certificate_id(data['chain'][-1])}, self.private)
            if path == '/deliver' and self.role == 'user':
                self.transport.queue.put(packed(data))
                return {'ok': True}
            if path == '/resolve' and self.role in ('root', 'ca'):
                name = data['subject']
                route = [self.name]
                chain = self.registry.get(name)
                if chain is None and not data.get('local_only'):
                    if self.role == 'ca':
                        result = request(self.parent_url, '/resolve', {'subject': name})
                        checked(result['answer'], self.chain[0]['body']['public'])
                        chain = result['answer']['body']['chain']
                        route += result['answer']['body']['route']
                    else:
                        for ca_name, url in self.ca_urls.items():
                            result = request(url, '/resolve', {'subject': name, 'local_only': True})
                            checked(result['answer'], self.registry[ca_name][-1]['body']['public'])
                            if result['answer']['body']['chain'] is not None:
                                chain = result['answer']['body']['chain']
                                route += result['answer']['body']['route']
                                break
                if chain is not None:
                    self.validate(chain)
                    if self.role == 'root':
                        self.check_status(chain)
                    elif len(chain) == 3 and chain[:2] == self.chain:
                        self.check_status(chain)
                return {'answer': signed({'subject': name, 'chain': chain, 'route': route}, self.private)}
            if path == '/root':
                return self.chain[:1]
            if path == '/enroll':
                expected = {'root': 'ca', 'ca': 'user'}.get(self.role)
                body = checked(data, data['body']['public'])
                if not self.chain or expected is None or body['role'] != expected:
                    raise ValueError('Выдача сертификата недоступна')
                name = body['subject']
                existing = self.registry.get(name)
                if existing and existing[-1]['body']['public'] == body['public'] and existing[-1]['body']['role'] == expected:
                    return existing
                if not name.strip() or name in self.registry or name in [c['body']['subject'] for c in self.chain]:
                    raise ValueError('Имя пустое или уже занято')
                if sum(c[-1]['body']['role'] == expected for c in self.registry.values()) >= 2:
                    raise ValueError('У центра уже два подчинённых')
                chain = self.chain + [self.certificate(name, expected, body['public'])]
                self.registry[name] = chain
                self.save()
                return chain
            if self.role != 'root':
                raise ValueError('Операция доступна только корневому УЦ')
            if path == '/publish':
                identity = self.validate(data['chain'])
                if any(self.certificate_id(c) in self.revoked for c in data['chain']):
                    raise ValueError('Отозванный сертификат нельзя зарегистрировать повторно')
                if identity['role'] == 'ca' and self.registry.get(identity['subject']) != data['chain']:
                    raise ValueError('Сначала получите новый сертификат у корня')
                if checked(data['proof'], identity['public']) != {'register': identity['subject']}:
                    raise ValueError('Неверное доказательство владения ключом')
                old = self.registry.get(identity['subject'])
                if old and old != data['chain']:
                    raise ValueError('Имя уже занято')
                self.registry[identity['subject']] = data['chain']
                if identity['role'] == 'ca' and data.get('url'):
                    self.ca_urls[identity['subject']] = data['url']
                self.save()
                return {'ok': True}
            if path == '/directory':
                return self.registry
            if path == '/messages':
                return self.messages
            if path == '/send':
                identity = self.validate(data['chain'])
                body = checked(data['packet'], identity['public'])
                if identity['role'] != 'user' or body['sender'] != identity['subject']:
                    raise ValueError('Неверный отправитель')
                recipient = self.registry.get(body['recipient'])
                if not recipient or self.validate(recipient)['role'] != 'user':
                    raise ValueError('Получатель не зарегистрирован')
                if any(m['packet']['body']['id'] == body['id'] for m in self.messages):
                    raise ValueError('Повтор сообщения')
                self.messages.append(data)
                return {'ok': True}
            raise ValueError('Неизвестная операция')

    def serve(self, port):
        node = self
        class Handler(BaseHTTPRequestHandler):
            def respond(self, data):
                result = packed(node.handle(self.path, data))
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(result)))
                self.end_headers()
                self.wfile.write(result)

            def do_GET(self):
                try:
                    self.respond(None)
                except Exception:
                    self.send_error(400, 'Request rejected')

            def do_POST(self):
                try:
                    size = int(self.headers.get('Content-Length', '0'))
                    if not 0 < size <= 1000000:
                        raise ValueError('Неверный размер')
                    self.respond(json.loads(self.rfile.read(size)))
                except Exception:
                    self.send_error(400, 'Request rejected')

            def log_message(self, *args):
                pass
        self.root_guard = None
        if self.role == 'root':
            self.root_guard = RootGuard()
            self.root_guard.acquire()
        try:
            self.server = ThreadingHTTPServer(('0.0.0.0', port), Handler)
        except Exception:
            if self.root_guard:
                self.root_guard.close()
            raise
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        if self.root_guard:
            self.root_guard.close()
