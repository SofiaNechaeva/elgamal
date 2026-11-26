"""Открывает настроенные окна сетевого учебного режима на одном компьютере."""
from argparse import ArgumentParser
from multiprocessing import get_context
from pki_backend import clear_saved_nodes

ROOT_PORT = 8000


def open_window(role_index, name, port, ca_port=None):
    from ui.pki_app import NetworkApp

    app = NetworkApp()
    app.role.current(role_index)
    app.update_role_fields()
    app.title(f'{app.role.get()} — {name}')
    app.fields['Имя'].set(name)
    app.fields['Порт'].set(str(port))
    app.fields['Корневой URL'].set(f'http://127.0.0.1:{ROOT_PORT}')
    if role_index == 1:
        app.fields['Собственный URL (для УЦ)'].set(f'http://127.0.0.1:{port}')
    if ca_port is not None:
        app.fields['URL своего УЦ'].set(f'http://127.0.0.1:{ca_port}')
    app.mainloop()


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('centers', type=int, metavar='ЧИСЛО_УЦ',
                        help='число подчинённых УЦ, по два пользователя на каждый')
    parser.add_argument('--clear', action='store_true',
                        help='удалить сохранённые ключи и сертификаты сетевых узлов перед запуском')
    if parser.parse_args(argv).clear:
        try:
            clear_saved_nodes()
        except OSError as error:
            parser.exit(1, f'Не удалось очистить сохранённые данные узлов: {error}\n')
    centers = parser.parse_args(argv).centers
    if centers < 0 or ROOT_PORT + 3 * centers > 65535:
        parser.error('число УЦ должно быть неотрицательным, а порты должны помещаться в диапазон до 65535')

    window_settings = [(0, 'root', ROOT_PORT)]
    for index in range(1, centers + 1):
        ca_port = ROOT_PORT + index
        window_settings.append((1, f'ca{index}', ca_port))
        for user_index in (2 * index - 1, 2 * index):
            user_port = ROOT_PORT + centers + user_index
            window_settings.append((2, f'user{user_index}', user_port, ca_port))

    context = get_context('spawn')
    windows = []
    for settings in window_settings:
        window = context.Process(target=open_window, args=settings)
        window.start()
        windows.append(window)
    for window in windows:
        window.join()
    return int(any(window.exitcode != 0 for window in windows))
    
if __name__ == '__main__':
    raise SystemExit(main())
