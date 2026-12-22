"""
Проверка актуальности рабочей конфигурации проекта ARMA
относительно эталонных шаблонов (*.yaml.example).

Сравниваются ТОЛЬКО наборы ключей и типов (значения не важны).

Эталонная конфигурация: configs/example-configs/**/*.yaml.example
Рабочая конфигурация:
    - configs/config.yaml
    - configs/modules/**/*.yaml
    - security/**/*.yaml

Маппинг example -> рабочий файл:
    configs/example-configs/config.yaml.example            -> configs/config.yaml
    configs/example-configs/modules/<g>/<n>.yaml.example   -> configs/modules/<g>/<n>.yaml
    configs/example-configs/security/<n>.yaml.example      -> security/<n>.yaml

Источник динамических узлов — project-manifest.yaml (секция configs).

Коды возврата:
    0 — расхождений и ошибок нет;
    1 — есть расхождения конфигурации;
    2 — ошибка (корень проекта / каталог эталонов / манифест / чтение YAML).
        Приоритет: 2 важнее 1.
"""

import argparse
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

import yaml


DEFAULT_EXAMPLE_DIR = 'configs/example-configs'
DEFAULT_WORK_CONFIG = 'configs/config.yaml'
DEFAULT_WORK_MODULES_DIR = 'configs/modules'
DEFAULT_WORK_SECURITY_DIR = 'security'
MANIFEST_FILENAME = 'project-manifest.yaml'


# ========== МАНИФЕСТ ==========
class ManifestError(Exception):
    """Ошибка структуры/чтения project-manifest.yaml."""


@dataclass
class Manifest:
    dynamic_root: set = field(default_factory=set)
    dynamic_keys: Dict[str, Dict[str, set]] = field(
        default_factory=lambda: {'scripts': {}, 'security': {}}
    )
    exclude_examples: set = field(default_factory=set)

def _normalize_rel_posix(value: str) -> str:
    """
    Нормализует относительный путь к POSIX-виду:
    обратные слэши -> '/', убирает ведущий './', приводит к PurePosixPath.
    """
    s = value.replace('\\', '/')
    while s.startswith('./'):
        s = s[2:]
    return PurePosixPath(s).as_posix()


def _load_manifest(project_root: Path) -> Manifest:
    """
    Читает project-manifest.yaml и возвращает Manifest.

    Отсутствие файла / пустой файл / отсутствие configs / configs: null —
    warning и пустой Manifest (скрипт продолжает работу).
    Битый YAML, неверные типы — ManifestError (код 2).
    """
    manifest_path = project_root / MANIFEST_FILENAME

    if not manifest_path.exists():
        logging.warning(f"Манифест не найден: {manifest_path} — динамические узлы не загружены")
        return Manifest()

    try:
        with open(manifest_path, 'r', encoding='utf-8') as f:
            raw = yaml.safe_load(f)
    except Exception as e:
        raise ManifestError(f"не удалось прочитать манифест {manifest_path}: {e}")

    if raw is None:
        logging.warning(f"Манифест пуст: {manifest_path} — динамические узлы не загружены")
        return Manifest()

    if not isinstance(raw, dict):
        raise ManifestError(
            f"корень манифеста должен быть словарём, получено {type(raw).__name__}"
        )

    if 'configs' not in raw or raw['configs'] is None:
        logging.warning("В манифесте отсутствует секция configs — динамические узлы не загружены")
        return Manifest()

    configs = raw['configs']
    if not isinstance(configs, dict):
        raise ManifestError(
            f"секция configs должна быть словарём, получено {type(configs).__name__}"
        )

    manifest = Manifest()

    # --- dynamic_root ---
    dr = configs.get('dynamic_root')
    if dr is None:
        pass
    elif not isinstance(dr, list) or not all(isinstance(x, str) for x in dr):
        raise ManifestError("configs.dynamic_root должен быть списком строк")
    else:
        manifest.dynamic_root = {_normalize_rel_posix(x) for x in dr}

    # --- exclude_examples ---
    ee = configs.get('exclude_examples')
    if ee is None:
        pass
    elif not isinstance(ee, list) or not all(isinstance(x, str) for x in ee):
        raise ManifestError("configs.exclude_examples должен быть списком строк")
    else:
        manifest.exclude_examples = {_normalize_rel_posix(x) for x in ee}

    # --- dynamic_keys ---
    dk = configs.get('dynamic_keys')
    if dk is None:
        return manifest
    if not isinstance(dk, dict):
        raise ManifestError("configs.dynamic_keys должен быть словарём")

    # scripts
    scripts = dk.get('scripts')
    if scripts is None:
        pass
    elif not isinstance(scripts, dict):
        raise ManifestError("configs.dynamic_keys.scripts должен быть словарём")
    else:
        for stem, keys in scripts.items():
            if not isinstance(stem, str):
                raise ManifestError("configs.dynamic_keys.scripts: имена модулей должны быть строками")
            if keys is None:
                manifest.dynamic_keys['scripts'].setdefault(stem, set())
                continue
            if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
                raise ManifestError(
                    f"configs.dynamic_keys.scripts.{stem} должен быть списком строк"
                )
            manifest.dynamic_keys['scripts'].setdefault(stem, set()).update(keys)

    # security
    security = dk.get('security')
    if security is None:
        pass
    elif not isinstance(security, list):
        raise ManifestError("configs.dynamic_keys.security должен быть списком")
    else:
        for item in security:
            if not isinstance(item, dict):
                raise ManifestError(
                    "configs.dynamic_keys.security: элементы должны быть словарями {path, keys}"
                )
            path_val = item.get('path')
            keys_val = item.get('keys')
            if not isinstance(path_val, str):
                raise ManifestError(
                    "configs.dynamic_keys.security: поле path должно быть строкой"
                )
            norm_path = _normalize_rel_posix(path_val)
            if keys_val is None:
                manifest.dynamic_keys['security'].setdefault(norm_path, set())
                continue
            if not isinstance(keys_val, list) or not all(isinstance(k, str) for k in keys_val):
                raise ManifestError(
                    f"configs.dynamic_keys.security[{norm_path}]: keys должен быть списком строк"
                )
            manifest.dynamic_keys['security'].setdefault(norm_path, set()).update(keys_val)

    return manifest


# ========== ОПРЕДЕЛЕНИЕ КОРНЯ ПРОЕКТА ==========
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


# ========== ЗАГРУЗКА YAML ==========
def _load_yaml(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Читает YAML-файл.

    Returns:
        (data, None)   — успешно прочитан mapping (или пустой/null -> {});
        (None, error)  — YAML не парсится, файл не читается или корень не mapping.
    """
    if not path.exists():
        return None, f"файл не найден: {path}"

    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
    except Exception as e:
        return None, f"ошибка чтения YAML {path}: {e}"

    if data is None:
        return {}, None
    if not isinstance(data, dict):
        return None, f"YAML {path} не является словарём (получено {type(data).__name__})"

    return data, None


# ========== КЛАССИФИКАЦИЯ ФАЙЛА ==========
def _classify_file(work_rel_posix: str, manifest: Manifest) -> str:
    """
    'B' — валидация схемы динамического корня.
    'A/C/D' — обычное рекурсивное сравнение.
    """
    if work_rel_posix in manifest.dynamic_root:
        return 'B'
    return 'A/C/D'


def _get_dynamic_keys(work_file: Path, project_root: Path, manifest: Manifest) -> set:
    """
    Возвращает множество динамических путей для конкретного рабочего файла.
    """
    work_rel_posix = work_file.relative_to(project_root).as_posix()

    if work_rel_posix.startswith('security/'):
        return set(manifest.dynamic_keys['security'].get(work_rel_posix, set()))
    if work_rel_posix.startswith('configs/modules/'):
        return set(manifest.dynamic_keys['scripts'].get(work_file.stem, set()))
    return set()


# ========== СРАВНЕНИЕ КЛЮЧЕЙ ==========
def _compare_keys(
    example: Dict[str, Any],
    work: Dict[str, Any],
    dynamic_keys: set,
    prefix: str = '',
) -> Tuple[List[str], List[str], List[str]]:
    missing_in_work: List[str] = []
    extra_in_work: List[str] = []
    actual: List[str] = []

    def _full(key: str) -> str:
        return f"{prefix}.{key}" if prefix else key

    for key, ex_val in example.items():
        full_path = _full(key)
        if key not in work:
            missing_in_work.append(full_path)
            continue
        wk_val = work[key]
        if full_path in dynamic_keys or key in dynamic_keys:
            actual.append(full_path)
            continue
        actual.append(full_path)
        if isinstance(ex_val, dict) and isinstance(wk_val, dict):
            sub = _compare_keys(ex_val, wk_val, dynamic_keys, full_path)
            missing_in_work.extend(sub[0])
            extra_in_work.extend(sub[1])
            actual.extend(sub[2])

    for key in work:
        if key not in example:
            extra_in_work.append(_full(key))

    return missing_in_work, extra_in_work, actual

def _compare_keys_for_schema(
    schema: Dict[str, Any],
    work: Dict[str, Any],
    prefix: str = '',
) -> Tuple[List[str], List[str], List[str]]:
    missing: List[str] = []
    extra: List[str] = []
    actual: List[str] = []

    def _full(key: str) -> str:
        return f"{prefix}.{key}" if prefix else key

    for key, sch_val in schema.items():
        full_path = _full(key)
        if key not in work:
            missing.append(full_path)
            continue
        wk_val = work[key]
        actual.append(full_path)
        if isinstance(sch_val, dict) and isinstance(wk_val, dict):
            sub = _compare_keys_for_schema(sch_val, wk_val, full_path)
            missing.extend(sub[0])
            extra.extend(sub[1])
            actual.extend(sub[2])

    for key in work:
        if key not in schema:
            extra.append(_full(key))

    return missing, extra, actual

# ========== СХЕМА ДИНАМИЧЕСКОГО КОРНЯ ==========
def _merge_schema_into(
    target: Dict[str, Any],
    source: Dict[str, Any],
) -> None:
    for k, v in source.items():
        if isinstance(v, dict):
            if k not in target or not isinstance(target[k], dict):
                target[k] = {}
            _merge_schema_into(target[k], v)
        else:
            target.setdefault(k, None)

def _build_dynamic_schema(
    example: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[str]]:
    """
    Возвращает (schema, skipped_names).
    skipped_names — имена не-словарных эталонных экземпляров (для warning).
    """
    schema: Dict[str, Any] = {}
    skipped: List[str] = []
    for inst_name, inst_val in example.items():
        if not isinstance(inst_val, dict):
            skipped.append(f"{inst_name} ({type(inst_val).__name__})")
            continue
        _merge_schema_into(schema, inst_val)
    return schema, skipped

def _validate_dynamic_root(
    example: Dict[str, Any],
    work: Dict[str, Any],
    example_rel: str,
) -> Tuple[
    List[str],
    List[str],
    List[str],
    Dict[str, Dict[str, List[Any]]],
    int,
]:
    schema, skipped = _build_dynamic_schema(example)

    if skipped:
        logging.warning(
            f"{example_rel}: пропущено не-словарных эталонных экземпляров: "
            f"{len(skipped)} ({', '.join(skipped)})"
        )

    if not work:
        return [], [], [], {}, len(skipped)

    all_missing: List[str] = []
    all_extra: List[str] = []
    all_actual: List[str] = []
    per_key_report: Dict[str, Dict[str, List[Any]]] = {}

    for instance_name, wk_val in work.items():
        if not isinstance(wk_val, dict):
            per_key_report[instance_name] = {
                'missing': [], 'extra': [], 'actual': [],
            }
            continue

        missing, extra, actual = _compare_keys_for_schema(
            schema, wk_val, prefix=instance_name
        )
        per_key_report[instance_name] = {
            'missing': missing, 'extra': extra, 'actual': actual,
        }
        all_missing.extend(missing)
        all_extra.extend(extra)
        all_actual.extend(actual)

    return all_missing, all_extra, all_actual, per_key_report, len(skipped)

# ========== МАППИНГ EXAMPLE -> WORK ==========
def _example_to_work_path(
    example_file: Path,
    example_dir: Path,
    project_root: Path,
) -> Path:
    """
    Строит путь к рабочему файлу по эталонному.
    """
    rel = example_file.relative_to(example_dir)
    rel_work = rel.with_suffix('')  # <name>.yaml.example -> <name>.yaml

    parts = rel_work.parts
    if not parts:
        return project_root / rel_work

    top = parts[0]
    if top == 'config.yaml':
        return project_root / DEFAULT_WORK_CONFIG
    if top == 'modules':
        return project_root / DEFAULT_WORK_MODULES_DIR / Path(*parts[1:])
    if top == 'security':
        return project_root / DEFAULT_WORK_SECURITY_DIR / Path(*parts[1:])

    logging.warning(f"Неизвестная ветка эталонного конфига: {rel}")
    return project_root / rel_work


# ========== СБОР ЭТАЛОННЫХ ФАЙЛОВ ==========
def _collect_example_files(
    example_dir: Path,
    exclude: set,
) -> List[Path]:
    if not example_dir.is_dir():
        raise RuntimeError(f"Директория эталонных конфигов не найдена: {example_dir}")
    result: List[Path] = []
    for p in example_dir.rglob('*.yaml.example'):
        if not p.is_file():
            continue
        rel = p.relative_to(example_dir).as_posix()
        logging.debug(f"CHECK rel={rel!r} exclude={exclude!r}")
        if rel in exclude:
            logging.debug(f"Исключён из проверки: {rel}")
            continue
        result.append(p)
    return sorted(result)

# ========== ОТЧЁТ ==========
@dataclass
class _FileReport:
    example_file: Path
    work_file: Path
    file_class: str
    # Для A/C/D:
    missing: List[str] = field(default_factory=list)
    extra: List[str] = field(default_factory=list)
    actual: List[str] = field(default_factory=list)
    # Для B:
    per_key_report: Dict[str, Dict[str, List[Any]]] = field(default_factory=dict)
    # Статусы:
    missing_work_file: bool = False
    read_error: Optional[str] = None
    b_empty_work: bool = False
    b_empty_schema: bool = False
    b_skipped_examples: int = 0


def _print_report(
    reports: List[_FileReport],
    project_root: Path,
    verbose: bool,
) -> int:
    """
    Печатает отчёт. Возвращает код возврата (0/1/2).
    """
    print("==== Сравнение рабочей конфигурации и эталонной ====")
    print("Расхождения в рабочих конфигурационных файлов по отношению к эталонным")
    print()

    files_total = len(reports)
    files_with_diff = 0
    missing_files = 0
    total_missing = 0
    total_extra = 0
    errors = 0
    warnings_total = 0

    for r in reports:
        ex_rel = r.example_file.relative_to(project_root)
        wk_rel = r.work_file.relative_to(project_root)

        # Без --verbose полностью скрываем файлы без расхождений и ошибок.
        # Ошибки чтения/структуры, отсутствие рабочего файла — показываем всегда.
        if not verbose and not (
            r.read_error
            or r.b_empty_schema
            or r.missing_work_file
            or r.b_empty_work
            or r.missing
            or r.extra
        ):
            continue

        print(f"=== {wk_rel} (рабочая) vs {ex_rel} (эталонная) ===")

        # --- Ошибки чтения / структуры ---
        if r.read_error:
            print(f"[ERROR] {r.read_error}")
            print()
            errors += 1
            continue

        if r.b_empty_schema:
            print("[ERROR] эталонный файл не содержит пригодной схемы динамического корня")
            print()
            errors += 1
            continue

        if r.missing_work_file:
            print("[MISSING] рабочий файл не найден")
            print()
            missing_files += 1
            files_with_diff += 1
            continue

        # --- Класс B ---
        if r.file_class == 'B':
            print("-- Динамический корень: валидация схемы --")
            if r.b_empty_work:
                print("[WARN] файл не содержит ни одного экземпляра скрипта")
                print()
                warnings_total += 1
                continue

            has_diff = False
            inst_total = len(r.per_key_report)
            inst_with_diff = 0

            for inst_name, rep in r.per_key_report.items():
                inst_has_diff = bool(rep['missing'] or rep['extra'])
                if inst_has_diff:
                    has_diff = True
                    inst_with_diff += 1
                    print(f"Ключ `{inst_name}`:")
                    for p in rep['missing']:
                        print(f"  [MISSING] {_strip_prefix(p, inst_name)}")
                    for p in rep['extra']:
                        print(f"  [EXTRA] {_strip_prefix(p, inst_name)}")
                    if verbose and rep['actual']:
                        print(f"  [INFO] актуальные ({len(rep['actual'])})")
                        for p in rep['actual']:
                            print(f"    - {_strip_prefix(p, inst_name)}")
                elif verbose:
                    print(f"Ключ `{inst_name}`:")
                    print("  [OK] все параметры актуальны")
                    if rep['actual']:
                        for p in rep['actual']:
                            print(f"    - {_strip_prefix(p, inst_name)}")

            print(f"-- Экземпляров: {inst_total}, с расхождениями: {inst_with_diff} --")

            warnings_total += r.b_skipped_examples
            total_missing += len(r.missing)
            total_extra += len(r.extra)
            if has_diff:
                files_with_diff += 1
            print()
            continue

        # --- Класс A/C/D ---
        has_diff = bool(r.missing or r.extra)
        if r.missing:
            print(f"-- Отсутствуют актуальные параметры ({len(r.missing)}) --")
            for k in r.missing:
                print(f"   - {k}")
        if r.extra:
            print(f"-- Присутствуют неактуальные параметры ({len(r.extra)}) --")

        if not has_diff:
            print("-- Изменений не обнаружено --")
            if verbose:
                print(f"[OK] актуальные ({len(r.actual)})")
                for k in r.actual:
                    print(f"   - {k}")
        else:
            if verbose and r.actual:
                print(f"[INFO] Совпавшие ключи ({len(r.actual)})")
                for k in r.actual:
                    print(f"   - {k}")

        total_missing += len(r.missing)
        total_extra += len(r.extra)
        if has_diff:
            files_with_diff += 1
        print()

    # --- Сводка ---
    print("==== Сводка ====")
    print(f"Файлов проверено: {files_total}")
    print(f"Файлов с расхождениями: {files_with_diff}")
    print(f"Отсутствующих рабочих файлов: {missing_files}")
    print(f"MISSING параметров: {total_missing}")
    print(f"EXTRA параметров: {total_extra}")
    print(f"Ошибок: {errors}")
    print(f"Предупреждений: {warnings_total}")

    if errors > 0:
        return 2
    if files_with_diff > 0:
        return 1
    return 0


def _strip_prefix(path_key: str, instance_name: str) -> str:
    """Срезает префикс '<instance_name>.' для читаемости вывода B."""
    prefix = f"{instance_name}."
    if path_key.startswith(prefix):
        return path_key[len(prefix):]
    return path_key


# ========== MAIN ==========
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Сравнение рабочей и эталонной конфигурации проекта ARMA"
    )
    parser.add_argument(
        '--verbose', action='store_true',
        help="Показывать список актуальных параметров",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s: %(message)s',
    )

    script_path = Path(__file__).resolve()
    try:
        project_root = _find_project_root(script_path.parent)
    except RuntimeError as e:
        logging.error(str(e))
        return 2

    # --- Манифест ---
    try:
        manifest = _load_manifest(project_root)
    except ManifestError as e:
        logging.error(f"Ошибка манифеста: {e}")
        return 2

    example_dir = project_root / DEFAULT_EXAMPLE_DIR

    try:
        example_files = _collect_example_files(example_dir, manifest.exclude_examples)
    except RuntimeError as e:
        logging.error(str(e))
        return 2

    reports: List[_FileReport] = []

    for example_file in example_files:
        work_file = _example_to_work_path(example_file, example_dir, project_root)
        work_rel_posix = work_file.relative_to(project_root).as_posix()
        file_class = _classify_file(work_rel_posix, manifest)

        report = _FileReport(
            example_file=example_file,
            work_file=work_file,
            file_class=file_class,
        )

        # Эталон
        ex_data, ex_err = _load_yaml(example_file)
        if ex_err:
            report.read_error = ex_err
            reports.append(report)
            continue
        assert ex_data is not None

        # Рабочий файл отсутствует
        if not work_file.exists():
            report.missing_work_file = True
            reports.append(report)
            continue

        wk_data, wk_err = _load_yaml(work_file)
        if wk_err:
            report.read_error = wk_err
            reports.append(report)
            continue
        assert wk_data is not None

        if file_class == 'B':
            # Проверка, присутствует ли в эталоне хоть один dict-экземпляр
            if not any(isinstance(v, dict) for v in ex_data.values()):
                report.b_empty_schema = True
                reports.append(report)
                continue

            if not wk_data:
                report.b_empty_work = True
                reports.append(report)
                continue

            example_rel = example_file.relative_to(project_root).as_posix()
            missing, extra, actual, per_key, skipped_count = (
                _validate_dynamic_root(ex_data, wk_data, example_rel)
            )
            report.missing = missing
            report.extra = extra
            report.actual = actual
            report.per_key_report = per_key
            report.b_skipped_examples = skipped_count
        else:
            dynamic_keys = _get_dynamic_keys(work_file, project_root, manifest)
            missing, extra, actual = _compare_keys(
                ex_data, wk_data, dynamic_keys
            )
            report.missing = missing
            report.extra = extra
            report.actual = actual

        reports.append(report)

    return _print_report(reports, project_root, args.verbose)


if __name__ == '__main__':
    sys.exit(main())
