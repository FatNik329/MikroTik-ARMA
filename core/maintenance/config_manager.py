"""
Менеджер конфигураций для модулей системы ARMA.

Источники конфигурации (по возрастанию приоритета):
    1. configs/config.yaml                — глобальный конфиг (низший приоритет)
    2. configs/modules/<module_name>.yaml — конфиг конкретного модуля (высший приоритет)

Поддерживаются два формата script_name:
    '<module>-<Script>' — скрипт с дефисом.
        Модульный файл: плоский, ключ верхнего уровня = <Script>.
        Глобальный файл: {<module>: {<Script>: {...}}}.
    '<module>'          — скрипт без дефиса (одиночный).
        Модульный файл: плоский, весь файл = конфигурация скрипта.
        Глобальный файл: {<module>: {...}} (без второго уровня).
"""

import logging
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import yaml


DEFAULT_CONFIG_PATH = 'configs/config.yaml'
DEFAULT_MODULES_DIR = 'configs/modules'


def _split_script_name(script_name: str) -> Tuple[str, Optional[str]]:
    """
    Разбирает имя скрипта на имя модуля и ключ скрипта.

    'ip_analyst-ExampleScript1' -> ('ip_analyst', 'ExampleScript1')
    'dns_fwd'                   -> ('dns_fwd', None)

    Args:
        script_name: Полное имя скрипта (обычно __name__ или Path(__file__).stem).

    Returns:
        Кортеж (module_name, script_key | None).
        script_key is None означает «одиночный скрипт модуля без дефиса».
    """
    if '-' in script_name:
        module_name, script_key = script_name.split('-', 1)
        return module_name, script_key
    return script_name, None

def _find_module_file(modules_dir: str, module_name: str) -> Optional[Path]:
    """
    Рекурсивно ищет файл <module_name>.yaml в modules_dir и поддиректориях.

    Возвращает Path первого найденного файла или None.
    """
    base = Path(modules_dir)
    if not base.is_dir():
        return None
    target = f"{module_name}.yaml"
    for path in base.rglob(target):
        if path.is_file():
            return path
    return None

def _load_yaml(path: Path) -> Dict[str, Any]:
    """
    Читает YAML-файл и возвращает словарь. При любой проблеме — пустой dict.

    Args:
        path: Путь к YAML-файлу.

    Returns:
        Содержимое файла как dict или {} при ошибке/отсутствии.
    """
    if not path.exists():
        logging.debug(f"Файл конфигурации не найден: {path}")
        return {}

    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
    except Exception as e:
        logging.warning(f"Ошибка чтения YAML {path}: {e}")
        return {}

    if not isinstance(data, dict):
        logging.warning(f"YAML {path} не является словарём — игнорируется")
        return {}

    return data


def _extract_from_module_file(
    data: Dict[str, Any],
    script_key: Optional[str],
) -> Dict[str, Any]:
    """
    Вырезает конфигурацию скрипта из модульного YAML (плоская структура).

    Если script_key задан — берётся data[script_key].
    Если script_key is None — весь файл считается конфигурацией скрипта.

    Args:
        data: Содержимое модульного YAML-файла.
        script_key: Ключ скрипта или None.

    Returns:
        Словарь параметров скрипта (может быть пустым).
    """
    if script_key is None:
        return dict(data)

    script_section = data.get(script_key)
    if not isinstance(script_section, dict):
        return {}
    return dict(script_section)


def _extract_from_global_file(
    data: Dict[str, Any],
    module_name: str,
    script_key: Optional[str],
) -> Dict[str, Any]:
    """
    Вырезает конфигурацию скрипта из глобального YAML (иерархическая структура).

    script_key задан — берётся data[module_name][script_key].
    script_key is None — берётся data[module_name] целиком.

    Args:
        data: Содержимое глобального YAML-файла.
        module_name: Имя модуля.
        script_key: Ключ скрипта или None.

    Returns:
        Словарь параметров скрипта (может быть пустым).
    """
    module_section = data.get(module_name)
    if not isinstance(module_section, dict):
        return {}

    if script_key is None:
        return dict(module_section)

    script_section = module_section.get(script_key)
    if not isinstance(script_section, dict):
        return {}
    return dict(script_section)

def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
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

def get_config(
    script_name: str,
    config_path: str = DEFAULT_CONFIG_PATH,
    modules_dir: str = DEFAULT_MODULES_DIR,
) -> Dict[str, Any]:
    """
    Возвращает итоговую конфигурацию для скрипта.

    Приоритет: configs/modules/*/<module>.yaml > configs/config.yaml.

    Поддерживает два формата script_name:
        '<module>-<Script>' — скрипт с дефисом.
        '<module>'          — одиночный скрипт без дефиса.

    Args:
        script_name: Полное имя скрипта (обычно __name__ или Path(__file__).stem).
        config_path: Путь к глобальному YAML-конфигу.
        modules_dir: Директория с модульными YAML-конфигами.

    Returns:
        Объединённый словарь параметров. Пустой, если конфигурация не найдена.
    """
    module_name, script_key = _split_script_name(script_name)

    # --- Глобальный конфиг (низший приоритет) ---
    global_data = _load_yaml(Path(config_path))
    global_config = _extract_from_global_file(
        data=global_data,
        module_name=module_name,
        script_key=script_key,
    )

    # --- Модульный конфиг (высший приоритет) ---
    module_file = _find_module_file(modules_dir, module_name)
    module_data = _load_yaml(module_file) if module_file else {}
    module_config = _extract_from_module_file(
        data=module_data,
        script_key=script_key,
    )

    # --- Merge: модульный поверх глобального (глубокий) ---
    final_config = _deep_merge(global_config, module_config)
    overridden = [
        key for key, value in module_config.items()
        if key in global_config and global_config[key] != value
    ]

    # --- Логирование источников ---
    sources = []
    if global_config:
        sources.append(config_path)
    if module_config:
        sources.append(str(module_file))

    context = f"{module_name}/{script_key}" if script_key else module_name
    if not sources:
        logging.warning(
            f"Конфигурация для {context} не найдена "
            f"ни в {config_path}, ни в {modules_dir}"
        )
    else:
        logging.info(f"Конфигурация {context}: источники — {', '.join(sources)}")
        if overridden:
            logging.warning(
                f"Конфигурация {context}: параметры переопределены модульным файлом: "
                f"{', '.join(sorted(overridden))}"
            )

    return final_config
