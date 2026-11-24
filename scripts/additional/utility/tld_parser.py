import logging
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
import re
import idna
import requests
import yaml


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

from core.maintenance.config_manager import get_config  # noqa: E402


# ========== КОНСТАНТЫ, НЕ ЯВЛЯЮЩИЕСЯ КОНФИГУРАЦИЕЙ ==========
SCRIPT_NAME = _SCRIPT_PATH.stem
LOG_FILENAME = f"{SCRIPT_NAME}.log"
HTML_TLD_PATTERN = (
    r'<span class="domain tld"><a href="[^"]*">'
    r'(\.?[\w\u0400-\u04FF-]+)</a></span>'
)

# Обязательные ключи конфигурации (точечные пути)
_REQUIRED_KEYS = (
    'paths.input_file_tld',
    'paths.output_file_tld',
    'paths.template_dir_yaml',
    'paths.log_dir',
    'download.url',
    'logging.level',
)


# ========== ЧТЕНИЕ И ВАЛИДАЦИЯ КОНФИГУРАЦИИ ==========
def _bootstrap_logging() -> None:
    """Временное логирование до чтения конфига (только в stderr)."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S',
        handlers=[logging.StreamHandler()],
    )


def _get_nested(config: Dict[str, Any], dotted_key: str) -> Any:
    """Возвращает значение по точечному пути или None."""
    node: Any = config
    for part in dotted_key.split('.'):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def load_and_validate_config() -> Dict[str, Any]:
    """
    Загружает конфиг через config_manager и валидирует обязательные ключи.

    Returns:
        Валидный словарь конфигурации.

    Raises:
        SystemExit: если конфиг пуст или отсутствуют обязательные ключи.
    """
    config = get_config(SCRIPT_NAME)

    if not config:
        logging.error(
            "Конфигурация для '%s' не найдена. Проверьте "
            "configs/config.yaml или configs/modules/%s.yaml",
            SCRIPT_NAME, SCRIPT_NAME,
        )
        sys.exit(1)

    missing = [
        key for key in _REQUIRED_KEYS
        if _get_nested(config, key) is None
    ]
    if missing:
        logging.error(
            "В конфигурации '%s' отсутствуют обязательные ключи: %s",
            SCRIPT_NAME, ', '.join(missing),
        )
        sys.exit(1)

    return config


def setup_logging(log_dir: str, level_name: str) -> None:
    """
    Перенастраивает корневой логгер: файл + stderr.

    Args:
        log_dir: Директория для лог-файла.
        level_name: Имя уровня логирования ('DEBUG', 'INFO', ...).
    """
    level = getattr(logging, str(level_name).upper(), None)
    if not isinstance(level, int):
        logging.error("Некорректный уровень логирования: %r", level_name)
        sys.exit(1)

    log_path = Path(log_dir) / LOG_FILENAME
    log_path.parent.mkdir(parents=True, exist_ok=True)

    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)

    formatter = logging.Formatter(
        fmt='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S',
    )
    file_handler = logging.FileHandler(log_path)
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)

    root.setLevel(level)
    root.addHandler(file_handler)
    root.addHandler(stream_handler)


# ========== БИЗНЕС-ЛОГИКА ==========
def download_source_file(
    url: str,
    input_file_tld: str,
    timeout: int = 30,
) -> Optional[str]:
    """
    Скачивает файл с доменами (HTML или TXT).

    Args:
        url: URL источника.
        input_file_tld: Базовый путь для сохранения (суффикс определится).
        timeout: Таймаут запроса в секундах.

    Returns:
        Фактический путь сохранения или None при ошибке.
    """
    try:
        logging.info("Скачивание файла URL: %s", url)

        response = requests.get(url, timeout=timeout)
        response.raise_for_status()

        if url.endswith('.txt'):
            file_extension = '.txt'
        elif url.endswith('.html') or 'iana.org/domains/root/db' in url:
            file_extension = '.html'
        else:
            if response.text.strip().startswith('#'):
                file_extension = '.txt'
            else:
                file_extension = '.html'

        actual_path = str(Path(input_file_tld).with_suffix(file_extension))
        Path(actual_path).parent.mkdir(parents=True, exist_ok=True)

        with open(actual_path, 'w', encoding='utf-8') as f:
            f.write(response.text)

        logging.info("Файл скачан и сохранен: %s", actual_path)
        return actual_path

    except requests.exceptions.RequestException as e:
        logging.error("Ошибка при скачивании файла: %s", e)
        return None
    except Exception as e:
        logging.error("Неожиданная ошибка при скачивании: %s", e)
        return None


def parse_tld_domains(content: str, url: str) -> list:
    """
    Парсит содержимое и извлекает список TLD доменов.

    Args:
        content: Содержимое скачанного файла.
        url: URL источника (для определения формата).

    Returns:
        Список доменов с ведущей точкой в нижнем регистре.
    """
    domains: list = []

    if url.endswith('.txt') or content.strip().startswith('#'):
        logging.info("Обнаружен текстовый формат данных")
        for line in content.split('\n'):
            line = line.strip()
            if line and not line.startswith('#'):
                domain = '.' + line.lower()
                domains.append(domain)
                logging.debug("Найден домен: %s", domain)
    else:
        logging.info("Обнаружен HTML формат данных")
        try:
            matches = re.findall(HTML_TLD_PATTERN, content)
            for domain in matches:
                if not domain.startswith('.'):
                    domain = '.' + domain
                domains.append(domain)
                logging.debug("Найден домен: %s", domain)
        except Exception as e:
            logging.error("Ошибка при парсинге HTML: %s", e)
            return []

    logging.info("Всего найдено доменов: %s", len(domains))
    return domains


def load_existing_domains(output_file_tld: str) -> set:
    """Загружает существующие домены из выходного файла."""
    existing_domains: set = set()

    try:
        if Path(output_file_tld).exists():
            with open(output_file_tld, 'r', encoding='utf-8') as f:
                for line in f:
                    domain = line.strip()
                    if domain:
                        existing_domains.add(domain)
            logging.info("Загружено %s существующих доменов", len(existing_domains))
        else:
            logging.info("Выходной файл не существует, будет создан новый")
    except Exception as e:
        logging.error("Ошибка при чтении файла: %s", e)

    return existing_domains


def save_domains_incrementally(new_domains: list, output_file_tld: str) -> Optional[list]:
    """Сохраняет домены инкрементально с сортировкой."""
    try:
        existing_domains = load_existing_domains(output_file_tld)
        all_domains = existing_domains.union(set(new_domains))
        sorted_domains = sorted(all_domains)

        Path(output_file_tld).parent.mkdir(parents=True, exist_ok=True)
        with open(output_file_tld, 'w', encoding='utf-8') as f:
            for domain in sorted_domains:
                f.write(f"{domain}\n")

        new_count = len(all_domains) - len(existing_domains)
        logging.info("Сохранено доменов: %s (новых: %s)",
                     len(sorted_domains), new_count)
        logging.info("Результаты сохранены в: %s", output_file_tld)

        return sorted_domains

    except Exception as e:
        logging.error("Ошибка при сохранении доменов: %s", e)
        return None


def convert_domain_to_filename(domain: str) -> Tuple[str, str, str]:
    """
    Конвертирует домен в имя файла.

    Returns:
        Кортеж (имя_файла, punycode_домен, комментарий).
    """
    try:
        domain_name = domain.lstrip('.')

        if domain_name.lower().startswith('xn--'):
            try:
                unicode_domain = idna.decode(domain_name.lower())
                comment = f"#.{unicode_domain}"
                logging.debug("Декодирован punycode домен: '%s' -> '#.%s'",
                              domain, unicode_domain)
            except Exception:
                comment = f"#{domain}"
                logging.debug("Punycode домен (не удалось декодировать): %s", domain)

            filename = domain_name.lower()
            return filename, domain, comment

        elif any(ord(char) > 127 for char in domain_name):
            try:
                punycode_domain = idna.encode(domain_name).decode('ascii')
                punycode_with_dot = '.' + punycode_domain
                filename = punycode_domain
                comment = f"#{domain}"
                logging.debug("Конвертирован IDN домен: '%s' -> '%s'",
                              domain, punycode_with_dot)
            except Exception as e:
                logging.warning("Ошибка конвертации IDN '%s': %s", domain, e)
                filename = domain_name
                punycode_with_dot = domain
                comment = f"#{domain}"

            return filename, punycode_with_dot, comment

        else:
            filename = domain_name
            comment = f"#{domain}"
            return filename, domain, comment

    except Exception as e:
        logging.error("Ошибка при обработке домена '%s': %s", domain, e)
        original = domain if domain.startswith('.') else '.' + domain
        return domain.lstrip('.'), domain, f"#{original}"


def create_yaml_templates(domains: list, template_dir_yaml: str) -> bool:
    """
    Создает YAML шаблон для каждого домена.

    Создает только те файлы, которых еще нет в целевой директории.
    """
    try:
        if not domains or not isinstance(domains, list):
            logging.error("Некорректный список доменов для создания YAML: %s", domains)
            return False

        yaml_dir = Path(template_dir_yaml)
        yaml_dir.mkdir(parents=True, exist_ok=True)
        logging.info("Директория для YAML шаблонов: %s", yaml_dir.absolute())

        created_count = 0
        skipped_count = 0
        error_count = 0

        for domain in domains:
            try:
                filename, punycode_domain, comment = convert_domain_to_filename(domain)
                yaml_file_path = yaml_dir / f"{filename}.yaml"

                if not yaml_file_path.exists():
                    yaml_data = {'target_domains': [punycode_domain]}
                    yaml_content = yaml.dump(
                        yaml_data, default_flow_style=False,
                        allow_unicode=True, indent=2, sort_keys=False,
                    )
                    full_content = f"{comment}\n{yaml_content}"

                    with open(yaml_file_path, 'w', encoding='utf-8') as f:
                        f.write(full_content)

                    created_count += 1
                    logging.debug("Создан YAML файл: %s", yaml_file_path.name)
                else:
                    skipped_count += 1
                    logging.debug("YAML файл уже существует, пропускаем: %s",
                                  yaml_file_path.name)

            except Exception as e:
                error_count += 1
                logging.error("Ошибка при создании YAML для домена '%s': %s",
                              domain, e)

        logging.info("YAML шаблонов: создано %s, пропущено %s, ошибок %s",
                     created_count, skipped_count, error_count)

        if error_count > 0:
            logging.warning("При создании YAML файлов возникло %s ошибок", error_count)
            return False
        return True

    except Exception as e:
        logging.error("Критическая ошибка при создании YAML файлов: %s", e)
        return False


def main() -> None:
    """Основная функция скрипта."""
    _bootstrap_logging()
    config = load_and_validate_config()

    paths = config['paths']
    download = config['download']
    logging_cfg = config['logging']

    setup_logging(
        log_dir=paths['log_dir'],
        level_name=logging_cfg['level'],
    )

    logging.info("\n=== Запуск %s - скрипт получения и парсинга TLD доменов ===",
                 SCRIPT_NAME)

    success = True

    actual_input_path = download_source_file(
        url=download['url'],
        input_file_tld=paths['input_file_tld'],
        timeout=download.get('timeout', 30),
    )
    if not actual_input_path:
        logging.error("Ошибка при скачивании файла.")
        sys.exit(1)

    try:
        with open(actual_input_path, 'r', encoding='utf-8') as f:
            file_content = f.read()
        logging.info("Файл прочитан успешно: %s", actual_input_path)
    except Exception as e:
        logging.error("Ошибка при чтении файла: %s", e)
        sys.exit(1)

    domains = parse_tld_domains(file_content, download['url'])
    if not domains:
        logging.error("Ошибка при извлечении доменов из файла.")
        sys.exit(1)

    saved_domains = save_domains_incrementally(
        new_domains=domains,
        output_file_tld=paths['output_file_tld'],
    )

    if not saved_domains:
        logging.error("Не удалось сохранить домены в файл")
        sys.exit(1)

    logging.info("Генерация YAML шаблонов")
    yaml_success = create_yaml_templates(
        domains=saved_domains,
        template_dir_yaml=paths['template_dir_yaml'],
    )

    if yaml_success:
        logging.info("YAML шаблоны успешно созданы")
    else:
        logging.warning("Возникли ошибки при генерации YAML шаблонов")
        success = False

    if success:
        logging.info("Скрипт %s успешно завершил работу", SCRIPT_NAME)
    else:
        logging.error("Скрипт %s завершил работу с ошибками", SCRIPT_NAME)
        sys.exit(1)


if __name__ == "__main__":
    main()
