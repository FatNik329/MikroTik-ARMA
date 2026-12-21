#!/usr/bin/env python3
"""
Краткое описание работы скрипта:
- Подключается к MikroTik через RouterOS API (с поддержкой SSL)
- Проверяет существование указанных адрес-листов
- Удаляет устаревшие статические записи (старше MAX_AGE)
- Выгружает записи из адрес-листов с фильтрацией по типу (домены/IP)

Конфигурация вынесена в YAML и загружается через core/maintenance/config_manager:
    configs/modules/getting_saving_addressLists.yaml — параметры скрипта (высший приоритет)
    configs/config.yaml                    — глобальный конфиг (низший приоритет)
"""


import logging
import os
import ssl
import sys
import ipaddress
from pathlib import Path
from datetime import datetime, timedelta
from routeros_api import RouterOsApiPool
from routeros_api.exceptions import RouterOsApiConnectionError, RouterOsApiCommunicationError
from typing import List, Dict, Optional, Union

# ========== ОПРЕДЕЛЕНИЕ КОРНЯ ПРОЕКТА И ПОДКЛЮЧЕНИЕ core/ ==========
def _find_project_root(start: Path) -> Path:
    """
    Ищет корень проекта вверх по дереву по наличию
    core/maintenance/config_manager.py.
    """
    for parent in [start, *start.parents]:
        if (parent / 'core' / 'maintenance' / 'config_manager.py').exists():
            return parent
    raise RuntimeError(
        f"Не удалось найти корень проекта (core/maintenance/config_manager.py) "
        f"выше {start}"
    )


_SCRIPT_PATH = Path(__file__).resolve()
_PROJECT_ROOT = _find_project_root(_SCRIPT_PATH.parent)
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# Модули core/
## Определение конфигурации и параметров
from core.maintenance.config_manager import get_config


# ===== Конфигурация скрипта (значения по умолчанию) =====
# Перекрываются содержимым configs/config.yaml и
# configs/modules/getting_saving_addressLists.yaml (модульный — высший приоритет).
DEFAULT_CONFIG = {
    'default_username': '<User_connect>',
    'default_password': '<Password_user>',
    'use_ssl': True,
    'port_api': 8728,
    'port_api_ssl': 8729,
    'special_credentials': {},
    'devices': [],
    'address_lists': ['list-IPServices'],
    'output_dir': 'raw-data/list-IPServices',
    'export_type': 'all',
    'max_age': '1000d 00:00:00',
    'filters': {
        'ignore_domain': True,
        'ignore_ips': False,
    },
}

# ===========
# ЛОГИРОВАНИЕ
# ===========
# Автоматическое определение имени лог файла
script_name = Path(__file__).stem  # Например: "getting_saving_addressLists"
log_filename = f"{script_name}.log"

# Создание директории в logs (автоматическое имя из названия скрипта)
log_path = Path(f'logs/additional/getting_saving_addressLists/{log_filename}')
log_path.parent.mkdir(parents=True, exist_ok=True)

# Настройка логирования (имеется DEBUG)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler(log_path),
        logging.StreamHandler()
    ]
)

# ==========
# ФУНКЦИОНАЛ
# ==========
def _deep_merge(base: Dict, override: Dict) -> Dict:
    """
    Рекурсивно сливает override поверх base.

    - dict + dict  -> рекурсивный merge
    - всё остальное (включая list) -> override заменяет base целиком

    Возвращает новый dict, не мутирует аргументы.
    """
    result = dict(base)
    for key, value in override.items():
        if (
            key in result
            and isinstance(result[key], dict)
            and isinstance(value, dict)
        ):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def resolve_device_credentials(ip: str, config: Dict) -> tuple:
    """
    Возвращает (username, password, use_ssl, port) для устройства.

    Приоритет:
        special_credentials[ip] > глобальные значения из config.
    Порт: если задан в special_credentials — берётся он;
          иначе port_api_ssl при use_ssl=True, иначе port_api.
    """
    special = config.get('special_credentials', {}).get(ip, {}) or {}

    username = special.get('username', config['default_username'])
    password = special.get('password', config['default_password'])
    use_ssl = special.get('use_ssl', config['use_ssl'])

    if 'port' in special:
        port = special['port']
    else:
        port = config['port_api_ssl'] if use_ssl else config['port_api']

    return username, password, use_ssl, port

def resolve_list_output_dir(list_entry, default_output_dir: str) -> tuple:
    """
    Возвращает (list_name, output_dir) для элемента address_lists.

    Поддерживает два формата элемента:
        "list-IPServices"                                  -> (name, default_output_dir)
        {"name": "ExampleList", "output_dir": "custom"}    -> (name, "custom")
    """
    if isinstance(list_entry, str):
        return list_entry, default_output_dir

    if isinstance(list_entry, dict):
        name = list_entry.get('name')
        if not name:
            logging.error(f"Элемент address_lists без 'name' пропущен: {list_entry}")
            return None, None
        output_dir = list_entry.get('output_dir', default_output_dir)
        return name, output_dir

    logging.error(f"Недопустимый формат элемента address_lists пропущен: {list_entry}")
    return None, None

def is_ip_address(address: str) -> bool:
    """
    Проверяет, является ли строка IP-адресом или префиксом (IPv4/IPv6).
    Возвращает True для IP, False для доменных имен.
    """
    try:
        # Очистка строки от пробелов
        address = address.strip()

        if not address:
            return False

        # Разделяет адрес и маску CIDR
        parts = address.split('/')
        base_address = parts[0]

        # Проверка на IP-адрес
        ipaddress.ip_address(base_address)

        # Проверка на корректность CIDR
        if len(parts) == 2:
            try:
                mask = int(parts[1])
                # Для IPv4 маска от 0 до 32, для IPv6 от 0 до 128
                if '.' in base_address:  # IPv4
                    if not (0 <= mask <= 32):
                        return False
                else:  # IPv4
                    if not (0 <= mask <= 128):
                        return False
            except ValueError:
                return False

        return True

    except (ValueError, ipaddress.AddressValueError):
        return False
    except Exception:
        return False


def parse_mikrotik_time(time_str: str) -> datetime:
    """Конвертирует время MikroTik (например 'aug/18/2025 06:42:22') в datetime."""
    return datetime.strptime(time_str, '%b/%d/%Y %H:%M:%S')


def is_entry_expired(creation_time_str: str, max_age: str) -> bool:
    """Проверяет, истек ли срок жизни записи."""
    try:
        # Парсинг максимального возраста
        days, time = max_age.split(' ')
        h, m, s = map(int, time.split(':'))
        max_delta = timedelta(days=int(days[:-1]), hours=h, minutes=m, seconds=s)

        # Парсинг время создания записи
        create_time = parse_mikrotik_time(creation_time_str)

        return datetime.now() - create_time > max_delta
    except Exception as e:
        logging.error(f"Ошибка проверки срока записи: {e}")
        return False


def cleanup_old_entries(api, list_name: str, max_age: str):
    """Удаляет устаревшие статические записи из адрес-листа."""
    try:
        resource = api.get_resource('/ip/firewall/address-list')
        entries = resource.get(list=list_name, dynamic='no')

        deleted_count = 0
        for entry in entries:
            if 'creation-time' in entry and is_entry_expired(entry['creation-time'], max_age):
                resource.remove(id=entry['id'])
                logging.info(f"Удалена устаревшая запись: {entry['address']} (создана {entry['creation-time']})")
                deleted_count += 1

        logging.info(f"Удалено {deleted_count} устаревших записей из листа '{list_name}'")
        return deleted_count
    except Exception as e:
        logging.error(f"Ошибка очистки листа '{list_name}': {e}")
        return 0


def create_ssl_context() -> ssl.SSLContext:
    """Создает SSL контекст с отключенной проверкой сертификата."""
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    return ssl_context


def connect_to_mikrotik(host: str, username: str, password: str, port: int, ssl_enabled: bool) -> Optional[RouterOsApiPool]:
    """Подключается к MikroTik устройству через RouterOS API."""
    try:
        ssl_context = create_ssl_context() if ssl_enabled else None

        pool = RouterOsApiPool(
            host=host,
            username=username,
            password=password,
            port=port,
            use_ssl=ssl_enabled,
            plaintext_login=True,
            ssl_context=ssl_context
        )
        api = pool.get_api()
        logging.info(f"Успешное подключение к {host}")
        return pool

    except RouterOsApiCommunicationError as e:
        # Обработка ошибки авторизации
        error_msg = str(e)
        if "invalid user name or password" in error_msg:
            logging.error(f"Ошибка авторизации на устройстве {host}. Проверьте учётные данные (логин, пароль).")
        else:
            logging.error(f"Ошибка связи с устройством {host}: {e}")
        return None

    except RouterOsApiConnectionError as e:
        logging.error(f"Ошибка подключения: {e}")
        return None
    except Exception as e:
        logging.error(f"Неожиданная ошибка при подключении: {e}", exc_info=True)
        return None


def check_address_list_exists(api, list_name: str) -> bool:
    """Проверяет существование адрес-листа на MikroTik."""
    try:
        ipv4_resource = api.get_resource('/ip/firewall/address-list')
        # Получение уникальных адрес-листов
        lists = set(item['list'] for item in ipv4_resource.get())
        return list_name in lists
    except Exception as e:
        logging.error(f"Ошибка при проверке существования адрес-листа: {e}")
        return False


def get_address_list_entries(
    api,
    list_name: str,
    entry_type: str = 'all',
    ignore_domain: bool = True,
    ignore_ips: bool = False,
) -> Optional[List[str]]:
    """Получает записи из адрес-листа MikroTik с фильтрацией по типу адреса."""
    try:
        ipv4_resource = api.get_resource('/ip/firewall/address-list')

        # Формирование параметров запроса
        params = {'list': list_name}
        if entry_type in ['static', 'dynamic']:
            params['dynamic'] = 'yes' if entry_type == 'dynamic' else 'no'

        items = ipv4_resource.get(**params)

        entries = []
        skipped_domains = 0
        skipped_ips = 0

        for item in items:
            if 'address' in item:
                address = item['address'].strip()

                if not address:  # Пропуск пустых адресов
                    continue

                # Определяет тип адреса
                is_ip = is_ip_address(address)

                # Применяет фильтры
                should_skip = False

                if ignore_domain and not is_ip:
                    should_skip = True
                    skipped_domains += 1
                    logging.debug(f"Пропущен домен: {address}")

                elif ignore_ips and is_ip:
                    should_skip = True
                    skipped_ips += 1
                    logging.debug(f"Пропущен IP: {address}")

                if not should_skip:
                    entries.append(address)

        if ignore_domain or ignore_ips:
            filter_info = []

            if ignore_domain and skipped_domains > 0:
                filter_info.append(f"домены: {skipped_domains}")
            if ignore_ips and skipped_ips > 0:
                filter_info.append(f"IP: {skipped_ips}")

            if filter_info:
                logging.info(f"Фильтрация листа '{list_name}': пропущено {', '.join(filter_info)} записей")

        logging.info(f"Найдено {len(entries)} записей в адрес-листе '{list_name}' (тип: {entry_type})")
        return entries if entries else None

    except Exception as e:
        logging.error(f"Ошибка при получении адрес-листа '{list_name}': {e}")
        return None


def save_to_file(addresses: Union[List[str], None], list_name: str, output_dir: str, device_ip: str) -> bool:
    """
    Сохраняет адреса в текстовый файл, перезаписывая предыдущие данные.
    Имя файла: <list_name>_<device_ip>.txt
    """
    try:
        # Создание директории
        os.makedirs(output_dir, exist_ok=True)

        if not output_dir.endswith('/') and not output_dir.endswith('\\'):
            output_dir += '/'

        # Санитайзим IP имени файла
        safe_ip = device_ip.replace(':', '_')
        filename = f"{output_dir}{list_name}_{safe_ip}.txt"

        # Перезапись файла
        with open(filename, 'w') as f:
            if addresses:
                for address in addresses:
                    f.write(f"{address}\n")
            else:
                f.write("# Адрес-лист пуст или не существует\n")

        logging.info(f"Результаты сохранены в {filename}")
        return True
    except IOError as e:
        logging.error(f"Ошибка ввода-вывода: {e}")
        return False
    except Exception as e:
        logging.error(f"Неожиданная ошибка при сохранении файла: {e}")
        return False


def main():
    """Основная функция процесса экспорта и очистки."""
    logging.info("\n=== Запуск %s - выгрузка адрес-листов MikroTik ===", script_name)

    # Загрузка конфигурации: дефолты <- configs/config.yaml <- configs/modules/<script>.yaml
    config = _deep_merge(DEFAULT_CONFIG, get_config(script_name))

    # Минимальная валидация
    if not config.get('devices'):
        logging.error("Список 'devices' пуст или отсутствует в конфигурации. Завершение работы.")
        return

    if config.get('export_type') not in ('static', 'dynamic', 'all'):
        logging.warning(
            f"Недопустимое значение export_type='{config.get('export_type')}'. "
            f"Используется 'all'."
        )
        config['export_type'] = 'all'

    # Информация о фильтрах
    filters = config.get('filters', {})
    ignore_domain = filters.get('ignore_domain', True)
    ignore_ips = filters.get('ignore_ips', False)
    if ignore_domain or ignore_ips:
        filter_info = []
        if ignore_domain:
            filter_info.append("домены")
        if ignore_ips:
            filter_info.append("IP-адреса")
        logging.info(f"Фильтрация: игнорирует {', '.join(filter_info)}")

    # Обход устройств
    for device_ip in config['devices']:
        logging.info(f"\n--- Устройство: {device_ip} ---")

        username, password, use_ssl, port = resolve_device_credentials(device_ip, config)
        logging.info(f"Подключение к {device_ip}: порт {port}, SSL={use_ssl}")

        pool = None
        try:
            pool = connect_to_mikrotik(device_ip, username, password, port, use_ssl)

            if not pool:
                logging.error(f"Не удалось подключиться к {device_ip}. Пропуск устройства.")
                continue

            api = pool.get_api()

            # Обработка конкретного адрес-листа
            for list_entry in config['address_lists']:
                list_name, list_output_dir = resolve_list_output_dir(
                    list_entry, config['output_dir']
                )
                if not list_name:
                    continue

                # Очистка устаревших записей (только статические)
                if not check_address_list_exists(api, list_name):
                    logging.warning(f"Адрес-лист '{list_name}' не существует на устройстве {device_ip}")
                    continue

                cleanup_old_entries(api, list_name, config['max_age'])

                # Получение актуальных адресов из листа
                addresses = get_address_list_entries(
                    api,
                    list_name,
                    config['export_type'],
                    ignore_domain,
                    ignore_ips,
                )

                if not save_to_file(addresses, list_name, list_output_dir, device_ip):
                    logging.error(f"Не удалось сохранить адрес-лист '{list_name}' для {device_ip}")

        finally:
            if pool:
                try:
                    pool.disconnect()
                    logging.info(f"Успешное отключение от {device_ip}")
                except Exception as e:
                    logging.error(f"Ошибка при отключении от {device_ip}: {e}", exc_info=True)

    logging.info("\n=== Выгрузка листов завершена ===")


if __name__ == "__main__":
    main()
