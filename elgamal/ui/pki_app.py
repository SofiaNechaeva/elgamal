"""Отдельный интерфейс сетевой PKI."""
import json
import tkinter as tk
import sys
from pathlib import Path
from tkinter import ttk, messagebox
from dataclasses import asdict
if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pki_backend import Node, request, packed, signed, checked, random_hex
from crypto.elgamal import sign, verify, Signature, PublicKey


class NetworkApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('Эль-Гамаль — сеть удостоверяющих центров')
        self.geometry('1050x820')
        self.node = None
        self.seen = set()
        self.protocol('WM_DELETE_WINDOW', self.close)
        outer = ttk.Frame(self, padding=10)
        outer.pack(fill='both', expand=True)
        setup = ttk.LabelFrame(outer, text='1. Роль и подключение', padding=8)
        setup.pack(fill='x')
        self.role = ttk.Combobox(setup, state='readonly', values=['Корневой УЦ', 'Удостоверяющий центр', 'Пользователь'])
        self.role.current(0)
        self.role.grid(row=0, column=1, sticky='ew')
        ttk.Label(setup, text='Роль').grid(row=0, column=0, sticky='w')
        self.fields = {}
        self.field_widgets = {}
        for row, (label, value) in enumerate([
            ('Имя', 'root'), ('Порт', '8000'), ('Корневой URL', 'http://127.0.0.1:8000'),
            ('Собственный URL (для УЦ)', 'http://127.0.0.1:8001'),
            ('URL своего УЦ', 'http://127.0.0.1:8001')], 1):
            caption = ttk.Label(setup, text=label)
            caption.grid(row=row, column=0, sticky='w', padx=4, pady=2)
            self.fields[label] = tk.StringVar(value=value)
            entry = ttk.Entry(setup, textvariable=self.fields[label])
            entry.grid(row=row, column=1, sticky='ew')
            self.field_widgets[label] = (caption, entry)
        setup.columnconfigure(1, weight=1)
        self.role.bind('<<ComboboxSelected>>', self.defaults)
        keys = ttk.LabelFrame(outer, text='Генерация ключей', padding=6)
        keys.pack(fill='x')
        ttk.Label(keys, text='p (необязательно):').pack(side='left')
        self.selected_p = ttk.Entry(keys, width=14)
        self.selected_p.insert(0, '23')
        self.selected_p.pack(side='left', padx=4)
        ttk.Label(keys, text='бит (если p пусто):').pack(side='left')
        self.bits = ttk.Combobox(keys, values=['16', '32', '64', '128', '256'], width=6, state='readonly')
        self.bits.set('32')
        self.bits.pack(side='left', padx=4)
        ttk.Button(keys, text='Генерация ключей', command=lambda: self.run(self.generate)).pack(side='left')
        bar = ttk.Frame(outer)
        bar.pack(fill='x', pady=6)
        self.action_buttons = {}
        for title, fn in [('Запустить узел', self.start), ('Получить свой сертификат', self.enroll), ('Получить', self.refresh), ('Удостоверить отправителя', self.certify_received)]:
            button = ttk.Button(bar, text=title, command=lambda f=fn: self.run(f))
            button.pack(side='left', padx=3)
            self.action_buttons[title] = button
        self.status = tk.StringVar(value='Выберите роль и запустите узел')
        ttk.Label(outer, textvariable=self.status).pack(anchor='w')
        tabs = ttk.Notebook(outer)
        tabs.pack(fill='both', expand=True, pady=8)
        exchange = ttk.Frame(tabs, padding=8)
        info = ttk.Frame(tabs, padding=8)
        tabs.add(exchange, text='Сообщения')
        tabs.add(info, text='Ключи, сертификаты и журнал')
        self.tabs, self.exchange_tab = tabs, exchange
        ttk.Label(exchange, text='2. Адрес получателя D (http://IP:порт)').pack(anchor='w')
        self.recipient = ttk.Entry(exchange)
        self.recipient.pack(fill='x')
        ttk.Label(exchange, text='Сообщение для подписи:').pack(anchor='w')
        self.message = self.text(exchange, 5)
        self.message.insert('1.0', 'Привет! Это подписанное сетевое сообщение.')
        ttk.Button(exchange, text='Подписать и отправить по сети →', command=lambda: self.run(self.send)).pack(anchor='w', pady=5)
        ttk.Label(exchange, text='3. Полученные сообщения и проверка подписи:').pack(anchor='w')
        self.inbox = self.text(exchange, 12)
        self.log = self.text(info, 25)
        self.revoke_frame = ttk.LabelFrame(info, text='Отзыв сертификатов, выданных этим центром', padding=6)
        self.revoke_frame.pack(fill='x')
        self.revoke_subject = ttk.Combobox(self.revoke_frame, state='readonly', postcommand=self.refresh_issued)
        self.revoke_subject.pack(side='left', fill='x', expand=True)
        ttk.Button(self.revoke_frame, text='Отозвать', command=lambda: self.run(self.revoke_certificate)).pack(side='left', padx=4)
        ttk.Button(info, text='Ключ скомпрометирован — заменить', command=lambda: self.run(self.rotate)).pack(fill='x')
        self.update_role_fields()

    def text(self, parent, height):
        frame = ttk.Frame(parent)
        frame.pack(fill='both', expand=True)
        widget = tk.Text(frame, height=height, wrap='word', font=('Consolas', 10))
        scroll = ttk.Scrollbar(frame, command=widget.yview)
        widget.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        widget.pack(fill='both', expand=True)
        return widget

    def defaults(self, event=None):
        index = self.role.current()
        self.fields['Имя'].set(['root', 'ca1', 'user1'][index])
        self.fields['Порт'].set(['8000', '8001', '8003'][index])
        self.update_role_fields()

    def update_role_fields(self):
        index = self.role.current()
        visible = {'Имя', 'Порт'}
        if index in (1, 2):
            visible.add('Корневой URL')
        if index == 1:
            visible.add('Собственный URL (для УЦ)')
        if index == 2:
            visible.add('URL своего УЦ')
        for label, widgets in self.field_widgets.items():
            for widget in widgets:
                if label in visible:
                    widget.grid()
                else:
                    widget.grid_remove()
        for title in ('Получить свой сертификат', 'Получить', 'Удостоверить отправителя'):
            button = self.action_buttons[title]
            button.pack_forget()
            if (title == 'Получить свой сертификат' and index != 0) or (title != 'Получить свой сертификат' and index == 2):
                button.pack(side='left', padx=3)
        if index == 2:
            self.tabs.add(self.exchange_tab, text='Сообщения')
            self.revoke_frame.pack_forget()
        else:
            self.tabs.hide(self.exchange_tab)
            self.revoke_frame.pack(fill='x')

    def refresh_issued(self):
        if self.node is None:
            self.revoke_subject['values'] = []
            return
        self.revoke_subject['values'] = sorted(name for name, chain in self.node.registry.items()
                                               if chain[-1]['body']['issuer'] == self.node.name)

    def revoke_certificate(self):
        self.require_node()
        name = self.revoke_subject.get()
        if not name:
            raise ValueError('Выберите сертификат для отзыва')
        if not messagebox.askyesno('Отзыв сертификата', f'Отозвать сертификат {name}? Старый сертификат больше не будет удостоверяться. При отзыве УЦ это касается всей его ветви.'):
            return
        self.node.revoke(name)
        self.revoke_subject.set('')
        self.refresh_issued()
        self.write({'Сертификат отозван': name})
        self.status.set('Сертификат отозван; возможна повторная выдача под тем же именем')

    def write(self, value):
        self.log.insert('end', json.dumps(value, ensure_ascii=False, indent=2) + '\n')
        self.log.see('end')

    def run(self, fn):
        try:
            fn()
        except Exception as error:
            self.status.set(str(error))
            messagebox.showerror('Сетевой режим', str(error))

    def require_node(self):
        if self.node is None:
            raise ValueError('Сначала запустите узел')

    def start(self):
        if self.node:
            raise ValueError('Узел уже запущен')
        name = self.fields['Имя'].get().strip()
        if not name:
            raise ValueError('Введите имя')
        node = Node(name, ['root', 'ca', 'user'][self.role.current()])
        node.serve(int(self.fields['Порт'].get()))
        self.node = node
        self.role.configure(state='disabled')
        self.status.set(f'Узел {name} запущен; роль {node.role}')
        if node.public is not None:
            self.write({'Загружен сохранённый открытый ключ': asdict(node.public)})
        else:
            self.status.set('Узел запущен. Нажмите «Генерация ключей»')

    def enroll(self):
        self.require_node()
        if self.node.public is None:
            raise ValueError('Сначала сгенерируйте ключи')
        if self.node.role == 'root':
            raise ValueError('Корневой сертификат уже создан')
        url = self.fields['Корневой URL'].get()
        root = request(url, '/root')
        if len(root) != 1 or root[0]['body']['role'] != 'root':
            raise ValueError('По указанному адресу нет корневого сертификата')
        checked(root[0], root[0]['body']['public'])
        root_public = root[0]['body']['public']
        if self.node.trusted_root is not None and self.node.trusted_root != root_public:
            raise ValueError('Ключ корня изменился относительно первого подключения')
        self.node.trusted_root = root_public
        self.node.save()
        if self.node.role != 'root':
            parent = url if self.node.role == 'ca' else self.fields['URL своего УЦ'].get()
            body = {'subject': self.node.name, 'role': self.node.role, 'public': asdict(self.node.public)}
            chain = request(parent, '/enroll', signed(body, self.node.private))
            self.node.chain = root
            self.node.validate(chain)
            self.node.chain = chain
        self.node.parent_url = url
        if self.node.role == 'ca':
            request(url, '/publish', {'chain': self.node.chain, 'url': self.fields['Собственный URL (для УЦ)'].get(), 'proof': signed({'register': self.node.name}, self.node.private)})
        self.node.save()
        self.write({'Цепочка сертификатов': self.node.chain})
        self.status.set('Сертификат получен, узел зарегистрирован')

    def generate(self):
        self.require_node()
        if self.node.public is not None and not messagebox.askyesno('Замена ключа', 'Ключи уже существуют. Заменить их и сбросить локальные сертификаты? Потребуется повторное удостоверение; сетевой отзыв старых сертификатов пока не реализован.'):
            return
        value = self.selected_p.get().strip()
        log = self.node.replace_compromised_key(bits=int(self.bits.get()), selected_p=int(value) if value else None)
        self.log.insert('end', log + '\n')
        self.seen.clear()
        self.write({'Новый открытый ключ': asdict(self.node.public)})
        self.status.set('Ключ заменён и сохранён. Требуется повторная сертификация подчинённых узлов.')

    def rotate(self):
        self.generate()

    def send(self):
        self.require_node()
        if self.node.role != 'user' or len(self.node.chain) != 3:
            raise ValueError('Отправка доступна пользователю с сертификатом')
        body = {'sender': self.node.name, 'recipient': self.recipient.get(),
                'text': self.message.get('1.0', 'end-1c'), 'id': random_hex(16)}
        signature, log = sign(packed(body), self.node.private)
        packet = {'body': body, 'signature': asdict(signature)}
        self.log.insert('end', log + '\n')
        self.node.transport.destination = self.recipient.get().strip()
        self.node.transport.send(packed({'packet': packet}))
        self.write({'Отправленный пакет': packet})
        self.status.set('Сообщение доставлено непосредственно получателю')

    def refresh_directory(self):
        self.require_node()
        if not self.node.chain:
            raise ValueError('Сначала получите сертификат')
        url = self.fields['Корневой URL'].get()
        directory = request(url, '/directory')
        users = []
        for chain in directory.values():
            identity = self.node.validate(chain)
            if identity['role'] == 'user':
                if identity['subject'] != self.node.name:
                    users.append(identity['subject'])
        users.sort()
        self.recipient['values'] = users
        if self.recipient.get() not in users:
            self.recipient.set(users[0] if users else '')
        self.status.set(f'Каталог обновлён. Получателей: {len(users)}')

    def refresh(self):
        self.require_node()
        raw = self.node.transport.receive_nowait()
        if raw is None:
            self.status.set('Новых сообщений нет')
            return
        self.pending = json.loads(raw)
        body = self.pending['packet']['body']
        self.inbox.insert('end', f"Получено от {body['sender']} (ещё не удостоверено):\n{body['text']}\n")
        self.status.set('Нажмите «Удостоверить отправителя»')

    def certify_received(self):
        self.require_node()
        if not getattr(self, 'pending', None):
            raise ValueError('Сначала получите сообщение')
        body = self.pending['packet']['body']
        result = request(self.fields['URL своего УЦ'].get(), '/resolve', {'subject': body['sender']})
        answer = checked(result['answer'], self.node.chain[-2]['body']['public'])
        if answer['subject'] != body['sender'] or answer['chain'] is None:
            raise ValueError('Отправитель не найден центрами')
        identity = self.node.validate(answer['chain'])
        if identity['subject'] != body['sender'] or identity['role'] != 'user':
            raise ValueError('Неверный сертификат отправителя')
        status = request(self.fields['Корневой URL'].get(), '/status', {'chain': answer['chain']})
        confirmation = checked(status, self.node.chain[0]['body']['public'])
        if confirmation != {'active': True, 'certificate': self.node.certificate_id(answer['chain'][-1])}:
            raise ValueError('Статус цепочки не подтверждён')
        checked(self.pending['packet'], identity['public'])
        self.write({'Маршрут удостоверения': answer['route'], 'Сертификаты': answer['chain']})
        self.inbox.insert('end', 'Отправитель удостоверен, подпись верна\n')
        self.status.set('Отправитель удостоверен через иерархию УЦ')

    def legacy_refresh(self):
        self.require_node()
        if not self.node.chain:
            raise ValueError('Сначала получите сертификат')
        url = self.fields['Корневой URL'].get()
        for item in request(url, '/messages'):
            identity = self.node.validate(item['chain'])
            body = checked(item['packet'], identity['public'])
            if identity['role'] != 'user' or identity['subject'] != body['sender']:
                raise ValueError('Неверный отправитель')
            if body['recipient'] == self.node.name and body['id'] not in self.seen:
                self.seen.add(body['id'])
                _, log = verify(packed(body), Signature(**item['packet']['signature']), PublicKey(**identity['public']))
                self.log.insert('end', log + '\n')
                self.inbox.insert('end', f"От: {body['sender']}\n{body['text']}\nЦепочка и подпись верны\n\n")
                self.inbox.see('end')
                self.write({'Принятый пакет': item})
        self.status.set('Связь с корнем установлена; сообщения получены и проверены')

    def poll(self):
        if self.node and self.node.chain:
            try:
                self.refresh()
            except Exception as error:
                self.status.set(f'Ошибка связи: {error}')
        self.after(2000, self.poll)

    def close(self):
        if self.node:
            self.node.close()
        self.destroy()


def main():
    NetworkApp().mainloop()


if __name__ == '__main__':
    main()
