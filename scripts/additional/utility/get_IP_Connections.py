import logging
import ssl
import os
import ipaddress
import json
import yaml
import sys
import tempfile
import shutil
from pathlib import Path
from datetime import datetime, timedelta
from typing import List, Set, Optional, Dict, Any
from routeros_api import RouterOsApiPool
from routeros_api.exceptions import RouterOsApiConnectionError, RouterOsApiCommunicationError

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

# ===== КОНФИГУРАЦИЯ СКРИПТА (legacy - дефолты, переопределяемые из YAML) =====
# Параметры по умолчанию
DEFAULT_USERNAME = 'MyUsername'
DEFAULT_PASSWORD = 'PasswordUsername'
API_PORT = 8728                  # API port (8728)
API_SSL_PORT = 8729              # API-SSL port (8729)
SSL = True                       # Use SSL (True/False)

CLEANUP_DAYS = 180               # Удалять записи, которые не появлялись более N дней (last_seen)

# Индивидуальные учетные данные и параметры для конкретных устройств
# Формат: "IP": ["username", "password", SSL, порт]
# Параметры SSL и порт опциональны
SPECIAL_CREDENTIALS: Dict[str, list] = {}

# Список устройств для получения списка Connection
DEVICES: List[str] = []

# Внешняя фильтрация
## Пути к файлам (можно указать 'none' для отключения фильтрации)
ASN_FILTER = 'none'              # 'none' или 'path/to/results-as.json'
DNS_FILTER = 'none'              # 'none' или 'path/to/results-dns.yaml'
OUTPUT_DIR = 'raw-data/All-Conn-IPs/'  # Директория для выходных данных *.json

# Фильтрация на уровне устройства (connections)
SRC_ADDRESS = 'ALL'              # 'ALL' | IP | ':port'
DST_ADDRESS = 'ALL'              # 'ALL' | IP | ':port'
CONN_MARK = 'none-mark'          # 'none-mark' | имя connection-mark

# ===== КОД СКРИПТА =====

# Автоматическое определение имени лог файла
script_name = Path(__file__).stem
log_filename = f"{script_name}.log"

# Создание директории в logs
log_path = Path(f'logs/additional/get_IP_Connections/{log_filename}')
log_path.parent.mkdir(parents=True, exist_ok=True)

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler(log_path),
        logging.StreamHandler()
    ]
)

# ===== ЗАГРУЗКА КОНФИГУРАЦИИ =====
def _parse_bool(value: Any, default: bool) -> bool:
    """Нормализует значение из YAML/JSON в bool.

    Поддерживает: bool, str ('true'/'false'/'yes'/'no'/'1'/'0'/'on'/'off'),
    int (0/1). При нераспознанном значении возвращает default и логирует
    предупреждение.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("true", "yes", "1", "on"):
            return True
        if normalized in ("false", "no", "0", "off"):
            return False
    logging.warning(
        f"Нераспознанное значение для SSL: {value!r}, используется default={default}"
    )
    return default

def _normalize_special_credentials(
    raw: Any, default_ssl: bool, default_port: int, default_ssl_port: int
) -> Dict[str, list]:
    """Валидирует и нормализует SPECIAL_CREDENTIALS из конфига.

    Ожидаемый формат: { "IP": [username, password, (ssl), (port)] }.
    Возвращает словарь с каноническими типами:
      [str username, str password, bool ssl, int port]
    Некорректные записи пропускаются с логированием.
    """
    if not raw:
        return {}

    if not isinstance(raw, dict):
        logging.error(
            f"SPECIAL_CREDENTIALS должен быть словарём, получено {type(raw).__name__}. "
            f"Индивидуальные учётные данные игнорируются."
        )
        return {}

    normalized: Dict[str, list] = {}

    for device_ip, creds in raw.items():
        if not isinstance(creds, (list, tuple)):
            logging.error(
                f"SPECIAL_CREDENTIALS[{device_ip!r}]: ожидается список "
                f"[username, password, (ssl), (port)], получено {type(creds).__name__}. "
                f"Запись пропущена."
            )
            continue

        if len(creds) < 2:
            logging.error(
                f"SPECIAL_CREDENTIALS[{device_ip!r}]: недостаточно элементов "
                f"(нужно минимум 2: username, password), получено {len(creds)}. "
                f"Запись пропущена."
            )
            continue

        username, password = creds[0], creds[1]
        if not isinstance(username, str) or not isinstance(password, str):
            logging.error(
                f"SPECIAL_CREDENTIALS[{device_ip!r}]: username/password должны быть "
                f"строками, получено {type(username).__name__}/{type(password).__name__}. "
                f"Запись пропущена."
            )
            continue

        ssl_flag = default_ssl
        if len(creds) > 2:
            ssl_flag = _parse_bool(creds[2], default=default_ssl)

        port = default_ssl_port if ssl_flag else default_port
        if len(creds) > 3:
            try:
                port = int(creds[3])
            except (ValueError, TypeError):
                logging.warning(
                    f"SPECIAL_CREDENTIALS[{device_ip!r}]: некорректный порт "
                    f"{creds[3]!r}, используется порт по умолчанию: {port}"
                )

        normalized[device_ip] = [username, password, ssl_flag, port]

    if normalized:
        logging.info(
            f"Нормализовано индивидуальных учётных данных: {len(normalized)}"
        )
    return normalized

_config = get_config(script_name)

DEFAULT_USERNAME = _config.get('default_username', DEFAULT_USERNAME)
DEFAULT_PASSWORD = _config.get('default_password', DEFAULT_PASSWORD)
API_PORT = _config.get('api_port', API_PORT)
API_SSL_PORT = _config.get('api_ssl_port', API_SSL_PORT)
SSL = _config.get('ssl', SSL)
CLEANUP_DAYS = _config.get('cleanup_days', CLEANUP_DAYS)

SPECIAL_CREDENTIALS = _normalize_special_credentials(
    _config.get('special_credentials', SPECIAL_CREDENTIALS),
    default_ssl=SSL,
    default_port=API_PORT,
    default_ssl_port=API_SSL_PORT,
)
DEVICES = _config.get('devices', DEVICES) or []

ASN_FILTER = _config.get('asn_filter', ASN_FILTER)
DNS_FILTER = _config.get('dns_filter', DNS_FILTER)
OUTPUT_DIR = _config.get('output_dir', OUTPUT_DIR)

SRC_ADDRESS = _config.get('src_address', SRC_ADDRESS)
DST_ADDRESS = _config.get('dst_address', DST_ADDRESS)
CONN_MARK = _config.get('conn_mark', CONN_MARK)

# ===== КОД СКРИПТА =====
def get_device_credentials(device_ip: str) -> tuple[str, str, bool, int]:
    """Получает учетные данные для конкретного устройства.
    """
    if device_ip in SPECIAL_CREDENTIALS:
        username, password, ssl_flag, port = SPECIAL_CREDENTIALS[device_ip]
        return username, password, ssl_flag, port

    ssl_flag = SSL
    port = API_SSL_PORT if ssl_flag else API_PORT
    return DEFAULT_USERNAME, DEFAULT_PASSWORD, ssl_flag, port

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
            logging.warning(f"Не удалось авторизоваться на устройстве {host}. Проверьте учётные данные (логин, пароль).")
        else:
            logging.error(f"Ошибка связи с устройством {host}: {error_msg}")
        return None

    except RouterOsApiConnectionError as e:
        logging.warning(f"Не удалось подключиться к {host}: {e}")
        return None

    except Exception as e:
        logging.error(f"Неожиданная ошибка при подключении к {host}: {e}", exc_info=True)
        return None

def get_connections(api, src_address: str, dst_address: str, conn_mark: str, as_json_file: str, dns_yaml_file: str, output_dir: str) -> List[Dict[str, Any]]:
    """Получает список соединений с MikroTik с применением фильтров."""
    try:
        connection_resource = api.get_resource('/ip/firewall/connection')

        # Выводит информацию о всех фильтрах
        logging.info("=== ОБЩИЕ ПАРАМЕТРЫ ===")
        logging.info(f"SRC_ADDRESS: '{src_address}'")
        logging.info(f"DST_ADDRESS: '{dst_address}'")
        logging.info(f"CONN_MARK: '{conn_mark}'")
        logging.info(f"ASN_FILTER: '{as_json_file}'")
        logging.info(f"DNS_FILTER: '{dns_yaml_file}'")
        logging.info(f"OUTPUT_DIR: '{output_dir}'")
        logging.info("=" * 30)

        # Получает ВСЕ соединения
        all_connections = connection_resource.get()
        logging.info(f"Всего соединений на устройстве: {len(all_connections)}")

        # Применяет фильтр программно
        filtered_connections = []

        for conn in all_connections:
            match = True

            # Фильтр по src-address (с обработкой портов)
            if src_address != 'ALL':
                conn_src = conn.get('src-address', '')
                if not conn_src:
                    match = False
                else:
                    # Если фильтр начинается с ':' - ищет порт
                    if src_address.startswith(':'):
                        port_to_find = src_address[1:]  # Убирает двоеточие
                        if ':' in conn_src:
                            _, port = conn_src.split(':', 1)
                            if port_to_find not in port:
                                match = False
                        else:
                            match = False  # Порт отсутствует в адресе
                    else:
                        # Обычный поиск по полному адресу
                        if src_address not in conn_src:
                            match = False

            # Фильтр по dst-address (с обработкой портов)
            if match and dst_address != 'ALL':
                conn_dst = conn.get('dst-address', '')
                if not conn_dst:
                    match = False
                else:
                    # Если фильтр начинается с ':' - ищет порт
                    if dst_address.startswith(':'):
                        port_to_find = dst_address[1:]  # Убирает двоеточие
                        if ':' in conn_dst:
                            _, port = conn_dst.split(':', 1)
                            if port_to_find not in port:
                                match = False
                        else:
                            match = False  # Порт отсутствует в адресе
                    else:
                        # Обычный поиск по полному адресу
                        if dst_address not in conn_dst:
                            match = False

            # Фильтр по connection-mark (точное совпадение в разных форматах)
            if match and conn_mark != 'none-mark':
                conn_mark_value = conn.get('connection-mark', '')

                # Проверяет разные возможные форматы connection-mark
                mark_matches = False

                # 1. Точное совпадение
                if conn_mark_value == conn_mark:
                    mark_matches = True

                # 2. Connection-mark в hex формате (0xXXXX)
                elif conn_mark_value.startswith('0x') and conn_mark.isdigit():
                    try:
                        # Конвертирует десятичное значение в hex для сравнения
                        decimal_value = int(conn_mark)
                        hex_value = f"0x{decimal_value:04x}"
                        if conn_mark_value.lower() == hex_value.lower():
                            mark_matches = True
                    except ValueError:
                        pass

                # 3. Connection-mark с префиксом/суффиксом
                elif conn_mark in conn_mark_value:
                    mark_matches = True

                if not mark_matches:
                    match = False

            if match:
                filtered_connections.append(conn)

        logging.info(f"После фильтрации осталось {len(filtered_connections)} соединений")

        # Логирование для connection-mark
        if conn_mark != 'none-mark':
            logging.debug("=== Детальная информация о connection-mark ===")
            mark_values = set()
            for conn in all_connections[:20]:  # Проверка первых 20 соединений
                mark = conn.get('connection-mark', 'NONE')
                mark_values.add(mark)
                logging.debug(f"Connection: SRC={conn.get('src-address')}, DST={conn.get('dst-address')}, MARK='{mark}'")
            logging.debug(f"Уникальные значения connection-mark в системе: {sorted(mark_values)}")

        return filtered_connections

    except Exception as e:
        logging.error(f"Ошибка при получении соединений: {e}", exc_info=True)
        return []

def resolve_extract_filter_type(src_address: str, dst_address: str) -> str:
    """Определяет, какие адреса извлекать из соединений: 'src' или 'dst'.

    Правило:
      - задан только SRC (не 'ALL')  -> 'src'
      - задан DST или оба заданы     -> 'dst'
      - оба 'ALL'                    -> 'dst' (поведение по умолчанию)
    """
    src_set = src_address != 'ALL'
    dst_set = dst_address != 'ALL'

    if src_set and not dst_set:
        return 'src'
    return 'dst'

def extract_addresses(connections: List[Dict[str, Any]], filter_type: str = 'dst') -> Set[str]:
    """Извлекает уникальные IPv4 адреса из списка соединений."""
    addresses = set()

    for conn in connections:
        # Выбирает поле в зависимости от типа фильтра
        if filter_type == 'src':
            addr = conn.get('src-address', '')
        else:  # 'dst'
            addr = conn.get('dst-address', '')

        if not addr:
            continue

        # Обработка разных форматов адресов
        try:
            # Убирает порт если есть (формат: 1.2.3.4:80)
            if ':' in addr:
                ip_part = addr.split(':')[0]
                # Проверка на IPv4
                ipaddress.IPv4Address(ip_part)
                addresses.add(ip_part)
                continue

            # Прямой IPv4 адрес (без порта)
            ipaddress.IPv4Address(addr)
            addresses.add(addr)

        except (ipaddress.AddressValueError, ValueError):
            # Пропуск невалидных IPv4
            continue

    logging.info(f"Извлечено {len(addresses)} уникальных IPv4 адресов ({'source' if filter_type == 'src' else 'destination'})")
    return addresses

def debug_connection_marks(api):
    """Функция отладки значений connection-mark на устройстве."""
    try:
        connection_resource = api.get_resource('/ip/firewall/connection')
        all_connections = connection_resource.get()

        mark_values = set()
        for conn in all_connections:
            mark = conn.get('connection-mark', 'NONE')
            if mark != 'NONE':
                mark_values.add(mark)

        logging.info(f"Все connection-mark на устройстве: {sorted(mark_values)}")

        # Проверка настроек firewall mangle rules
        try:
            mangle_resource = api.get_resource('/ip/firewall/mangle')
            mangle_rules = mangle_resource.get()

            connection_marks_in_rules = set()
            for rule in mangle_rules:
                mark = rule.get('connection-mark', '')
                new_mark = rule.get('new-connection-mark', '')
                if mark:
                    connection_marks_in_rules.add(mark)
                if new_mark:
                    connection_marks_in_rules.add(new_mark)

            logging.info(f"Connection-mark в mangle rules: {sorted(connection_marks_in_rules)}")

        except Exception as e:
            logging.warning(f"Не удалось получить mangle rules: {e}")

    except Exception as e:
        logging.error(f"Ошибка при отладке connection-mark: {e}")

def load_as_prefixes(as_json_file: str) -> List[ipaddress.IPv4Network]:
    """Загружает префиксы AS из JSON файла (опционально)."""
    if as_json_file.lower() == 'none':
        logging.info("Фильтрация по AS префиксам отключена")
        return []

    try:
        with open(as_json_file, 'r') as f:
            data = json.load(f)

        prefixes = []
        as_data = data.get('as_data', {})

        for asn, as_info in as_data.items():
            prefixes_v4 = as_info.get('prefixes_v4', [])
            for prefix in prefixes_v4:
                try:
                    network = ipaddress.IPv4Network(prefix)
                    prefixes.append(network)
                except ValueError:
                    continue

        logging.info(f"Загружено {len(prefixes)} IPv4 префиксов из {as_json_file}")
        return prefixes

    except Exception as e:
        logging.error(f"Ошибка при загрузке AS префиксов: {e}", exc_info=True)
        return []

def load_dns_ips(dns_yaml_file: str) -> Set[str]:
    """Загружает IP адреса из DNS YAML файла (опционально)."""
    if dns_yaml_file.lower() == 'none':
        logging.info("Фильтрация по DNS IP отключена")
        return set()

    try:
        with open(dns_yaml_file, 'r') as f:
            data = yaml.safe_load(f)

        ips = set()

        categories = data.get('categories', {})
        for category_name, category_data in categories.items():
            for domain, domain_info in category_data.items():
                # Обрабатка IPv4
                ipv4_data = domain_info.get('ipv4', {})
                if isinstance(ipv4_data, dict):
                    # Получение адреса из current
                    ipv4_current = ipv4_data.get('current', [])
                    for ip in ipv4_current:
                        try:
                            ipaddress.IPv4Address(ip)
                            ips.add(ip)
                        except ipaddress.AddressValueError:
                            continue

                    # Получение адреса из historical
                    ipv4_historical = ipv4_data.get('historical', {})
                    for ip in ipv4_historical.keys():
                        try:
                            ipaddress.IPv4Address(ip)
                            ips.add(ip)
                        except ipaddress.AddressValueError:
                            continue
                elif isinstance(ipv4_data, list):
                    # Старая структура (простой список)
                    for ip in ipv4_data:
                        try:
                            ipaddress.IPv4Address(ip)
                            ips.add(ip)
                        except ipaddress.AddressValueError:
                            continue

                ipv6_data = domain_info.get('ipv6', {})
                if isinstance(ipv6_data, dict):
                    # Получение адреса из current
                    ipv6_current = ipv6_data.get('current', [])
                    for ip in ipv6_current:
                        try:
                            ipaddress.IPv6Address(ip)
                        except ipaddress.AddressValueError:
                            continue

                    # Адреса из historical
                    ipv6_historical = ipv6_data.get('historical', {})
                    for ip in ipv6_historical.keys():
                        try:
                            ipaddress.IPv6Address(ip)
                        except ipaddress.AddressValueError:
                            continue
                elif isinstance(ipv6_data, list):
                    # Старая структура (простой список)
                    for ip in ipv6_data:
                        try:
                            ipaddress.IPv6Address(ip)
                        except ipaddress.AddressValueError:
                            continue

        logging.info(f"Загружено {len(ips)} IPv4 адресов из {dns_yaml_file}")
        return ips

    except Exception as e:
        logging.error(f"Ошибка при загрузке DNS IP: {e}", exc_info=True)
        return set()

def filter_by_as_prefixes(addresses: Set[str], prefixes: List[ipaddress.IPv4Network]) -> Set[str]:
    """Фильтрует адреса, которые входят в префиксы AS."""
    filtered_addresses = set()

    for addr in addresses:
        ip = ipaddress.IPv4Address(addr)
        for prefix in prefixes:
            if ip in prefix:
                filtered_addresses.add(addr)
                break

    logging.info(f"После фильтрации по AS префиксам осталось {len(filtered_addresses)} адресов")
    return filtered_addresses

def filter_by_dns_ips(addresses: Set[str], dns_ips: Set[str]) -> Set[str]:
    """Фильтрует адреса, которые отсутствуют в DNS данных."""
    filtered_addresses = addresses - dns_ips
    logging.info(f"После фильтрации по DNS IP осталось {len(filtered_addresses)} адресов")
    return filtered_addresses

def generate_filename(host: str, src_address: str, dst_address: str, conn_mark: str) -> str:
    """Генерирует имя файла по шаблону с учётом фильтров."""
    # Замена "." и ":" на "_"
    host_clean = host.replace('.', '_').replace(':', '_')

    # Обработка src_address
    if src_address != 'ALL':
        src_clean = f"src_{src_address.replace('.', '_').replace(':', '_')}"
    else:
        src_clean = 'src_ALL'

    # Обработка dst_address
    if dst_address != 'ALL':
        dst_clean = f"dst_{dst_address.replace('.', '_').replace(':', '_')}"
    else:
        dst_clean = 'dst_ALL'

    # Обработка conn_mark
    if conn_mark != 'none-mark':
        mark_clean = conn_mark.replace(' ', '_').replace(':', '_')
    else:
        mark_clean = 'none-mark'

    filename = f"{host_clean}:{src_clean}:{dst_clean}:{mark_clean}.txt"
    return filename

def save_results(addresses: Set[str], output_dir: str, filename: str, device_ip: Optional[str] = None):
    """Сохраняет результаты в JSON файл с атомарной записью."""
    try:
        os.makedirs(output_dir, exist_ok=True)
        filepath = os.path.join(output_dir, filename.replace('.txt', '.json'))


        existing_data = None
        if os.path.exists(filepath):
            try:
                # Проверка размера файла
                file_size = os.path.getsize(filepath)
                if file_size == 0:
                    logging.warning(f"Файл {filepath} пустой. Будет создан новый.")
                    existing_data = None
                else:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        existing_data = json.load(f)
            except json.JSONDecodeError as e:
                logging.error(f"JSON файл поврежден: {e}. Создание бэкапа и нового файла.")
                # Создает бэкап поврежденного файла
                backup_path = filepath + f".corrupted.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                shutil.copy2(filepath, backup_path)
                logging.info(f"Поврежденный файл сохранен как {backup_path}")
                existing_data = None
            except Exception as e:
                logging.error(f"Ошибка при чтении JSON файла: {e}")
                existing_data = None
        else:
            existing_data = None

        # Создание новых структур
        if existing_data is None:
            existing_data = create_new_data_structure(device_ip=device_ip)

        # Очистка устаревших записей
        if CLEANUP_DAYS > 0:
            existing_data = cleanup_old_addresses(existing_data, CLEANUP_DAYS)

        current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # Обновление source_device (актуализация для существующих файлов)
        if device_ip is not None:
            existing_data['metadata']['source_device'] = device_ip

        # Обновление адресов
        for addr in addresses:
            if addr in existing_data['addresses']:
                existing_data['addresses'][addr]['last_seen'] = current_time
                existing_data['addresses'][addr]['seen_count'] += 1
            else:
                existing_data['addresses'][addr] = {
                    'first_seen': current_time,
                    'last_seen': current_time,
                    'seen_count': 1
                }

        # Обновление метаданных
        existing_data['metadata']['last_updated'] = current_time
        existing_data['metadata']['total_addresses'] = len(existing_data['addresses'])

        # Атомарная запись данных
        temp_fd, temp_path = tempfile.mkstemp(
            dir=output_dir,
            prefix='.tmp_',
            suffix='.json'
        )

        try:
            with os.fdopen(temp_fd, 'w', encoding='utf-8') as f:
                json.dump(existing_data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(temp_fd)

            # Атомарное переименование (заменяет существующий файл)
            os.replace(temp_path, filepath)

            logging.info(f"Результаты сохранены в {filepath} (обработано {len(addresses)} адресов, всего записей: {len(existing_data['addresses'])})")

        except Exception as e:

            try:
                os.unlink(temp_path)
            except:
                pass
            raise e

    except Exception as e:
        logging.error(f"Ошибка при сохранении результатов: {e}", exc_info=True)

def create_new_data_structure(device_ip: Optional[str] = None) -> Dict[str, Any]:
    """Создает структуру данных для JSON файла.

    device_ip — устройство, для которого создаётся файл.
    Если None, в source_device будет пустая строка (для обратной совместимости).
    """
    current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    return {
        "metadata": {
            "created": current_time,
            "last_updated": current_time,
            "total_addresses": 0,
            "source_device": device_ip if device_ip is not None else "",
            "filters_applied": {
                "src_address": SRC_ADDRESS,
                "dst_address": DST_ADDRESS,
                "conn_mark": CONN_MARK,
                "asn_filter": ASN_FILTER,
                "dns_filter": DNS_FILTER
            },
            "cleanup_days": CLEANUP_DAYS
        },
        "addresses": {}
    }

def cleanup_old_addresses(data: Dict[str, Any], days: int) -> Dict[str, Any]:
    """Удаляет записи, которые не обновлялись более N дней (last_seen)."""
    if days <= 0:
        logging.info("Очистка устаревших записей отключена (CLEANUP_DAYS <= 0)")
        return data

    try:
        current_time = datetime.now()
        cutoff_time = current_time - timedelta(days=days)

        addresses_to_remove = []

        for addr, info in data['addresses'].items():
            try:
                last_seen = datetime.strptime(info['last_seen'], '%Y-%m-%d %H:%M:%S')
                if last_seen < cutoff_time:
                    addresses_to_remove.append(addr)
            except ValueError as e:
                logging.warning(f"Не удалось распарсить дату для адреса {addr}: {e}")
                continue

        # Удаляет устаревшие записи
        for addr in addresses_to_remove:
            del data['addresses'][addr]

        if addresses_to_remove:
            logging.info(f"Удалено {len(addresses_to_remove)} устаревших записей (неактивны > {days} дней)")
            logging.debug(f"Удаленные адреса: {addresses_to_remove[:10]}{'...' if len(addresses_to_remove) > 10 else ''}")
        else:
            logging.info(f"Устаревших записей не найдено (порог: {days} дней)")

        # Обновляет общее количество
        data['metadata']['total_addresses'] = len(data['addresses'])

        return data

    except Exception as e:
        logging.error(f"Ошибка при очистке устаревших записей: {e}", exc_info=True)
        return data

def process_single_device(device_ip: str) -> bool:
    """Обрабатывает одно устройство."""
    logging.info(f"\n--- Обработка устройства {device_ip} ---")

    pool = None
    try:
        # Получение учетных данных для устройства
        username, password, ssl_flag, port = get_device_credentials(device_ip)

        # Подключение к устройству
        pool = connect_to_mikrotik(device_ip, username, password, port, ssl_flag)

        if not pool:
            logging.debug(f"Не удалось подключиться к устройству {device_ip}")
            return False

        api = pool.get_api()

        # Вывод всех connection-mark на устройстве
        if CONN_MARK != 'none-mark':
            debug_connection_marks(api)

        # Получение соединения
        connections = get_connections(
            api=api,
            src_address=SRC_ADDRESS,
            dst_address=DST_ADDRESS,
            conn_mark=CONN_MARK,
            as_json_file=ASN_FILTER,
            dns_yaml_file=DNS_FILTER,
            output_dir=OUTPUT_DIR,
        )
        if not connections:
            logging.warning(f"Не найдено соединений по заданным фильтрам на устройстве {device_ip}")
            return True

        # Определение типа адресов для извлечения
        filter_type = resolve_extract_filter_type(SRC_ADDRESS, DST_ADDRESS)
        logging.info(f"Тип извлекаемых адресов: {filter_type}")
        extracted_addresses = extract_addresses(connections, filter_type=filter_type)

        if not extracted_addresses:
            logging.warning(f"Не найдено IPv4 адресов на устройстве {device_ip}")
            return True

        # Загрузка данных AS
        as_prefixes = []
        if ASN_FILTER.lower() != 'none':
            as_prefixes = load_as_prefixes(ASN_FILTER)
            if not as_prefixes:
                logging.warning("Не удалось загрузить AS префиксы, но продолжаем работу")
        else:
            logging.info("Пропускаем фильтрацию по AS префиксам")

        # Загрузка данных DNS
        dns_ips = set()
        if DNS_FILTER.lower() != 'none':
            dns_ips = load_dns_ips(DNS_FILTER)
        else:
            logging.info("Пропускаем фильтрацию по DNS IP")

        # Фильтрация по AS префиксам
        if as_prefixes:
            filtered_by_as = filter_by_as_prefixes(extracted_addresses, as_prefixes)
        else:
            filtered_by_as = extracted_addresses

        # Фильтрация по DNS (IP)
        if dns_ips:
            final_addresses = filter_by_dns_ips(filtered_by_as, dns_ips)
        else:
            final_addresses = filtered_by_as

        if not final_addresses:
            logging.warning(f"После фильтрации не осталось адресов на устройстве {device_ip}")
            return True

        # Генерация имени выходного файла и сохранение
        filename = generate_filename(device_ip, SRC_ADDRESS, DST_ADDRESS, CONN_MARK)
        save_results(final_addresses, OUTPUT_DIR, filename, device_ip=device_ip)

        logging.info(f"Обработка устройства {device_ip} завершена. Сохранено {len(final_addresses)} адресов")
        return True

    except RouterOsApiCommunicationError as e:
        error_msg = str(e)
        if "invalid user name or password" in error_msg:
            logging.error(f"Ошибка авторизации на устройстве {device_ip} во время выполнения команды. Проверьте учётные данные.")
        else:
            logging.error(f"Ошибка связи с устройством {device_ip} во время выполнения: {error_msg}")
        return False

    except Exception as e:
        logging.error(f"Ошибка при обработке устройства {device_ip}: {e}", exc_info=True)
        return False

    finally:
        if pool:
            try:
                pool.disconnect()
                logging.info(f"Успешное отключение от устройства {device_ip}")
            except Exception as e:
                logging.error(f"Ошибка при отключении от устройства {device_ip}: {e}", exc_info=True)

def main():
    """Основная функция для выполнения процесса анализа соединений."""
    logging.info("\n=== Запуск %s - анализ соединений (connection) MikroTik ===", script_name)
    logging.info(f"Количество устройств: {len(DEVICES)} шт.")

    success_count = 0
    failed_count = 0

    for device_ip in DEVICES:
        try:
            if process_single_device(device_ip):
                success_count += 1
            else:
                failed_count += 1
        except Exception as e:
            logging.error(
                f"Необработанное исключение при обработке устройства {device_ip}: {e}",
                exc_info=True,
            )
            failed_count += 1

    logging.info(f"\n=== Итоги обработки ===")
    logging.info(f"Успешно обработано: {success_count} устройств")
    logging.info(f"Не удалось обработать: {failed_count} устройств")
    logging.info("=== Обработка завершена ===")

if __name__ == "__main__":
    main()
