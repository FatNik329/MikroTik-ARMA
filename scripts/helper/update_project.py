#!/usr/bin/env python3
"""
update_project.py — обновлятор проекта MikroTik-ARMA.

Скачивает релиз с GitHub, применяет по project-manifest.yaml,
умеет откатываться на бэкап.

Запуск из корня проекта:
Тестовый запуск изменений (без изменений) - без --version берёт последний релиз
    python scripts/helper/update_project.py --plan --version <VERSION> -v

Обновление проекта - без --version берёт последний релиз
    python scripts/helper/update_project.py --apply --version <VERSION> -v

Откат проекта к определённой версии
    python scripts/helper/update_project.py --rollback --to <name_backup> -v
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import re
import json
import yaml
from dataclasses import dataclass, field
from functools import lru_cache
from datetime import datetime
from pathlib import Path
from typing import Any

# ========== КОНСТАНТЫ ==========

# Prod URL
GITHUB_REPO = "FatNik329/MikroTik-ARMA"
GITHUB_API_LATEST = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASE_URL = (
    "https://github.com/{repo}/releases/download/v{version}/{name}"
)

# Env-переменные для локального тестирования (перекрывают прод-URL).
# Если не заданы - используются прод-значения (GITHUB_API_LATEST, GITHUB_RELEASE_URL).
ENV_API_LATEST = "ARMA_API_LATEST"
ENV_RELEASE_URL = "ARMA_RELEASE_URL"

TARBALL_NAME = "MikroTik-ARMA-{version}.tar.gz"
CHECKSUMS_NAME = "checksums.sha256"
STAGING_DIRNAME = ".arma-staging"
BACKUP_DIRNAME = "backup"
USER_AGENT = "MikroTik-ARMA-updater-project"

EXIT_OK = 0
EXIT_CRITICAL = 1
EXIT_ENV = 2
EXIT_CHECKSUM = 3

TIMEOUT = 60

RETRY_ATTEMPTS = 3
RETRY_BACKOFF_SECONDS = (1, 2, 4)  # пауза перед 2-й, 3-й, ... попыткой скачивания

# ========== ЦВЕТА ==========

class C:
    """ANSI-цвета. Отключаются флагом --no-color."""
    enabled = True
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

    @classmethod
    def _c(cls, code: str, text: str) -> str:
        return f"{code}{text}{cls.RESET}" if cls.enabled else text

    @classmethod
    def red(cls, t: str) -> str: return cls._c(cls.RED, t)
    @classmethod
    def green(cls, t: str) -> str: return cls._c(cls.GREEN, t)
    @classmethod
    def yellow(cls, t: str) -> str: return cls._c(cls.YELLOW, t)
    @classmethod
    def blue(cls, t: str) -> str: return cls._c(cls.BLUE, t)
    @classmethod
    def cyan(cls, t: str) -> str: return cls._c(cls.CYAN, t)
    @classmethod
    def bold(cls, t: str) -> str: return cls._c(cls.BOLD, t)


# ========== ЛОГИРОВАНИЕ ==========

_VERBOSE = False


def info(msg: str) -> None:
    print(msg)


def verbose(msg: str) -> None:
    if _VERBOSE:
        print(C.cyan(f"[VERBOSE] {msg}"))


def warning(msg: str) -> None:
    print(C.yellow(f"[WARNING] {msg}"), file=sys.stderr)


def error(msg: str) -> None:
    print(C.red(f"[ERROR] {msg}"), file=sys.stderr)


# ========== ТЕСТИРОВАНИЕ ==========

def _resolve_endpoints() -> tuple[str, str]:
    """
    Возвращает (api_latest_url, release_url_template).

    Приоритет: env-переменные → прод-дефолты (GitHub).
    Для локального теста достаточно задать:
        ARMA_API_LATEST=http://127.0.0.1:8800/latest.json
        ARMA_RELEASE_URL=http://127.0.0.1:8800/{name}
    """
    api = os.environ.get(ENV_API_LATEST, "").strip() or GITHUB_API_LATEST
    rel = os.environ.get(ENV_RELEASE_URL, "").strip() or GITHUB_RELEASE_URL
    return api, rel

# Актуальные endpoint'ы (заполняются в main через _configure_endpoints).
_API_LATEST: str = ""
_RELEASE_URL_TMPL: str = ""

def _configure_endpoints() -> None:
    """Заполняет _API_LATEST / _RELEASE_URL_TMPL из env или прод-дефолтов."""
    global _API_LATEST, _RELEASE_URL_TMPL
    _API_LATEST, _RELEASE_URL_TMPL = _resolve_endpoints()
    if _API_LATEST != GITHUB_API_LATEST or _RELEASE_URL_TMPL != GITHUB_RELEASE_URL:
        warning(
            f"Источник релиза переопределён через env: "
            f"API={_API_LATEST}, RELEASE={_RELEASE_URL_TMPL}"
        )


# ========== КОРЕНЬ ПРОЕКТА ==========

def _find_project_root(start: Path) -> Path:
    """Ищет корень проекта вверх по дереву по наличию core/maintenance/config_manager.py."""
    for parent in [start, *start.parents]:
        if (parent / "core" / "maintenance" / "config_manager.py").exists():
            return parent
    raise RuntimeError(
        f"Не удалось найти корень проекта (core/maintenance/config_manager.py) "
        f"выше {start}"
    )


_SCRIPT_PATH = Path(__file__).resolve()
_PROJECT_ROOT: Path = Path(".")


# ========== YAML ==========

def _manifest_signature(manifest: dict[str, Any]) -> dict[str, list[str]]:
    """
    Извлекает из манифеста «сигнатуру» правил по секциям — для сравнения
    двух манифестов без учёта форматирования/порядка ключей.
    Возвращает {section: [отсортированные строки правил]}.

    Для template_clients в сигнатуру входит и match, и template —
    иначе изменение template-паттерна (при том же match) не будет
    замечено.
    """
    sig: dict[str, list[str]] = {}
    for section in ("managed", "template_clients", "user_owned"):
        entries: list[str] = []
        for kind in ("dir", "files"):
            for rule in _iter_manifest_rules(manifest, section, kind):
                match_pat = rule["match"]
                tpl_pat = rule.get("template")
                if tpl_pat:
                    entries.append(f"{match_pat} -> {tpl_pat}")
                else:
                    entries.append(match_pat)
        if entries:
            sig[section] = sorted(entries)

    # removed — отдельно, т.к. лежит в structure.removed или на верхнем уровне
    structure = manifest.get("structure")
    removed_rules = (
        structure.get("removed") if isinstance(structure, dict) else None
    )
    if removed_rules is None:
        removed_rules = manifest.get("removed")
    if isinstance(removed_rules, list):
        rem_pats: list[str] = []
        for entry in removed_rules:
            if isinstance(entry, str):
                rem_pats.append(entry)
            elif isinstance(entry, dict) and isinstance(entry.get("match"), str):
                rem_pats.append(entry["match"])
        if rem_pats:
            sig["removed"] = sorted(rem_pats)
    return sig

def _manifest_from_signature(signature: dict[str, Any]) -> dict[str, Any]:
    """
    Восстанавливает минимальный манифест из сигнатуры, сохранённой
    в state.json (_manifest_signature).

    Сигнатура имеет вид {section: ["pattern", "pattern -> template", ...]}.
    Восстановленный манифест пригоден только для _collect_managed_files
    и classify_path.

    Формат восстановления:
      - 'X -> Y'  → правило с match=X, template=Y (для template_clients)
      - 'X'       → правило с match=X
      - removed   → список строк-паттернов
    """
    manifest: dict[str, Any] = {"structure": {}}
    structure = manifest["structure"]

    for section in ("managed", "template_clients", "user_owned"):
        entries = signature.get(section)
        if not isinstance(entries, list):
            continue
        rules: list[dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, str):
                continue
            if " -> " in entry:
                match_pat, tpl_pat = entry.split(" -> ", 1)
                rules.append({"match": match_pat, "template": tpl_pat})
            else:
                rules.append({"match": entry})
        if rules:
            # В _iter_manifest_rules правила берутся из [section][kind],
            # kind ∈ {"dir", "files"}. Кладётся всё в "dir" — для
            # _collect_managed_files и classify_path kind не важен
            # (перебираются оба).
            structure[section] = {"dir": rules}

    removed = signature.get("removed")
    if isinstance(removed, list):
        structure["removed"] = [r for r in removed if isinstance(r, str)]

    return manifest

def _warn_manifest_diff(
    local_manifest: dict[str, Any],
    release_manifest: dict[str, Any],
) -> None:
    """
    Сравнивает правила локального и релизного манифестов.
    При расхождении выдаёт warning (не блокирует работу).
    """
    local_sig = _manifest_signature(local_manifest)
    release_sig = _manifest_signature(release_manifest)

    if local_sig == release_sig:
        verbose("Правила локального и релизного манифестов совпадают")
        return

    warning(
        "Правила project-manifest.yaml в релизе отличаются от локальных — "
        "план строится по манифесту РЕЛИЗА"
    )
    all_sections = sorted(set(local_sig) | set(release_sig))
    for section in all_sections:
        loc = set(local_sig.get(section, []))
        rel = set(release_sig.get(section, []))
        added = sorted(rel - loc)
        removed = sorted(loc - rel)
        if not added and not removed:
            continue
        if added:
            info(C.yellow(f"  [{section}] добавлено в релизе: {added}"))
        if removed:
            info(C.yellow(f"  [{section}] убрано в релизе: {removed}"))

def load_manifest(path: Path) -> dict[str, Any] | None:
    """Загружает project-manifest.yaml. None — если файла нет."""
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except yaml.YAMLError as e:
        warning(f"Не удалось разобрать {path}: {e}")
        return None
    if not isinstance(data, dict):
        warning(f"{path} не содержит mapping — игнорирование")
        return None
    return data


def read_version(path: Path) -> str | None:
    """Читает VERSION (одна строка, strip). None — если файла нет."""
    if not path.exists():
        return None
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as e:
        warning(f"Не удалось прочитать {path}: {e}")
        return None


# ========== МАТЧИНГ ПУТЕЙ ==========
def _glob_match_uncached(path: str, pattern: str) -> bool:
    """Реализация матчинга без кэша (см. docstring glob_match)."""
    path = path.replace(os.sep, "/").strip("/")
    pattern = pattern.replace(os.sep, "/").strip("/")

    if not pattern:
        return not path

    path_parts = [p for p in path.split("/") if p]
    pat_parts = [p for p in pattern.split("/") if p]

    @lru_cache(maxsize=None)
    def _match(pi: int, qi: int) -> bool:
        if qi == len(pat_parts):
            return pi == len(path_parts)

        pat = pat_parts[qi]

        if pat == "**":
            if _match(pi, qi + 1):
                return True
            if pi < len(path_parts) and _match(pi + 1, qi):
                return True
            return False

        if pi >= len(path_parts):
            return False
        if not fnmatch.fnmatchcase(path_parts[pi], pat):
            return False
        return _match(pi + 1, qi + 1)

    return _match(0, 0)


def glob_match(path: str, pattern: str) -> bool:
    """
    Матчинг пути по glob-паттерну с поддержкой ** (рекурсивно).

    Семантика — см. _glob_match_uncached.
    Результат кэшируется на уровне модуля: (path, pattern) -> bool.
    Кэш сбрасывается вместе с _WALK_CACHE через _walk_cache_clear().
    """
    key = (path, pattern)
    cached = _GLOB_CACHE.get(key)
    if cached is not None:
        return cached
    result = _glob_match_uncached(path, pattern)
    _GLOB_CACHE[key] = result
    return result

def _iter_manifest_rules(
    manifest: dict[str, Any],
    section: str,
    kind: str,
) -> list[dict[str, Any]]:
    """
    Достаёт список правил из manifest['structure'][section][kind].

    Поддерживает и «плоский» вариант (section на верхнем уровне) —
    для обратной совместимости со старыми манифестами.
    Возвращает только правила, у которых есть ключ 'match'.
    """
    structure = manifest.get("structure")
    if isinstance(structure, dict):
        node = structure.get(section)
    else:
        node = manifest.get(section)

    if not isinstance(node, dict):
        return []
    rules = node.get(kind) or []
    if not isinstance(rules, list):
        return []
    return [r for r in rules if isinstance(r, dict) and "match" in r]

def _iter_removed_patterns(manifest: dict[str, Any]) -> list[str]:
    """
    Достаёт список removed-паттернов из манифеста.

    Поддерживает:
      - structure.removed (основной формат) и manifest.removed (fallback);
      - элементы-строки и элементы-dict с ключом 'match'.

    Возвращает список строк-паттернов (пустой, если removed нет).
    """
    structure = manifest.get("structure")
    removed_rules = (
        structure.get("removed") if isinstance(structure, dict) else None
    )
    if removed_rules is None:
        removed_rules = manifest.get("removed")
    if not isinstance(removed_rules, list):
        return []

    pats: list[str] = []
    for entry in removed_rules:
        if isinstance(entry, str):
            pats.append(entry)
        elif isinstance(entry, dict) and isinstance(entry.get("match"), str):
            pats.append(entry["match"])
    return pats

def classify_path(rel_path: str, manifest: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """
    Определяет, к какому разделу относится путь.
    Порядок фиксирован: managed → template_clients → user_owned.
    Внутри раздела — по порядку, первое совпадение выигрывает.

    Возвращает (section, rule) или None, если путь не покрыт манифестом.
    """
    for section in ("managed", "template_clients", "user_owned"):
        for kind in ("dir", "files"):
            for rule in _iter_manifest_rules(manifest, section, kind):
                if glob_match(rel_path, rule["match"]):
                    return section, rule
    return None


# ========== ЗАГРУЗКА РЕЛИЗА ==========

def _retry(operation, *args, **kwargs):
    """
    Выполняет operation(*args, **kwargs) с ретраями при сетевых ошибках.

    Ретраятся только transient-ошибки: URLError (нет связи, таймаут),
    HTTPError с кодом 5xx или 429. HTTPError 4xx (кроме 429) — не
    ретраятся.

    Пробрасывает последнее исключение, если все попытки исчерпаны.
    """
    last_exc: Exception | None = None
    for attempt in range(RETRY_ATTEMPTS):
        try:
            return operation(*args, **kwargs)
        except urllib.error.HTTPError as e:
            # 4xx (кроме 429) — не ретраим, это не transient
            if e.code < 500 and e.code != 429:
                raise
            last_exc = e
        except urllib.error.URLError as e:
            last_exc = e

        if attempt < RETRY_ATTEMPTS - 1:
            delay = RETRY_BACKOFF_SECONDS[
                min(attempt, len(RETRY_BACKOFF_SECONDS) - 1)
            ]
            verbose(
                f"Сетевая ошибка ({last_exc}), повтор через {delay}с "
                f"(попытка {attempt + 2}/{RETRY_ATTEMPTS})"
            )
            time.sleep(delay)

    assert last_exc is not None
    raise last_exc


def _http_get(url: str, timeout: int = TIMEOUT) -> bytes:
    """GET с User-Agent и ретраями. Бросает urllib.error.URLError / HTTPError."""
    def _do() -> bytes:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()

    return _retry(_do)

def _url_exists(url: str) -> bool:
    """True — 2xx, False — 404. 405/501 (HEAD не поддержан) — фолбэк на GET.
    Транзиентные ошибки (URLError, HTTPError 5xx/429) ретраятся через _retry.
    """
    def _try(method: str) -> bool:
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            if method == "GET":
                resp.read(1)
            return True

    def _do() -> bool:
        try:
            return _try("HEAD")
        except urllib.error.HTTPError as e:
            if e.code in (405, 501):
                try:
                    return _try("GET")
                except urllib.error.HTTPError as e2:
                    if e2.code == 404:
                        return False
                    raise
            if e.code == 404:
                return False
            raise

    try:
        return _retry(_do)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise RuntimeError(f"HTTP {e.code}: {e.reason}") from e

def release_exists(version: str) -> bool:
    tarball_name = TARBALL_NAME.format(version=version)
    tarball_url = _RELEASE_URL_TMPL.format(
        repo=GITHUB_REPO, version=version, name=tarball_name
    )
    try:
        return _url_exists(tarball_url)
    except urllib.error.URLError as e:
        raise RuntimeError(
            f"Не удалось проверить существование релиза v{version}: {e.reason}"
        ) from e

def get_latest_version() -> str:
    """Возвращает последнюю версию с GitHub API (без префикса v)."""
    try:
        data = _http_get(_API_LATEST)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"GitHub API вернул HTTP {e.code}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"Не удалось связаться с GitHub API: {e.reason}") from e
    try:
        payload = json.loads(data)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Некорректный JSON от GitHub API: {e}") from e
    tag = payload.get("tag_name", "")
    if not tag:
        raise RuntimeError("В ответе GitHub API нет tag_name")
    return tag.removeprefix("v")

def _safe_extract_tar(tf: tarfile.TarFile, dest: Path) -> None:
    """
    Распаковка tar-архива в dest.

    На Python 3.12+ используется встроенный filter="data".
    На 3.10/3.11 — ручная проверка:
      - запрет абсолютных путей и '..' в имени;
      - запрет выхода за пределы dest (в т.ч. через симлинки);
      - запрет симлинков/хардлинков, ведущих наружу;
      - запрет device nodes и fifo;
      - запрет symlink swap (промежуточный компонент пути — симлинк).
    """
    try:
        tf.extractall(dest, filter="data")
        return
    except TypeError:
        pass

    dest_resolved = dest.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)

    def _is_within_dest(p: Path) -> bool:
        try:
            p.relative_to(dest_resolved)
            return True
        except ValueError:
            return False

    for member in tf.getmembers():
        name = member.name

        # 1. Запрет абсолютных путей, '\0' и '..' в имени.
        if "\0" in name:
            raise RuntimeError(f"Небезопасный путь в архиве (NUL): {name!r}")
        if name.startswith("/") or name.startswith("\\"):
            raise RuntimeError(f"Небезопасный путь в архиве: {name!r}")

        target = (dest / name).resolve()
        if not _is_within_dest(target):
            raise RuntimeError(
                f"Путь в архиве выходит за пределы каталога распаковки: {name!r}"
            )

        # 2. Запрет device nodes и fifo.
        if member.isdev() or member.isfifo():
            raise RuntimeError(
                f"В архиве обнаружен специальный файл: {name!r}"
            )

        # 3. Запрет симлинков/хардлинков, ведущих наружу.
        if member.issym() or member.islnk():
            link_target = (target.parent / member.linkname).resolve()
            if not _is_within_dest(link_target):
                raise RuntimeError(
                    f"Ссылка в архиве ведёт за пределы каталога: "
                    f"{name!r} -> {member.linkname!r}"
                )
            # Хардлинк на абсолютный путь — тоже запрет
            if member.islnk() and (
                member.linkname.startswith("/")
                or member.linkname.startswith("\\")
                or "\0" in member.linkname
            ):
                raise RuntimeError(
                    f"Хардлинк в архиве ведёт на абсолютный путь: "
                    f"{name!r} -> {member.linkname!r}"
                )

        # 4. Symlink swap: ни один промежуточный компонент пути
        #    не должен быть симлинком (уже существующим в dest).
        #    Проверка от dest вниз по компонентам name.
        parts = [p for p in name.replace("\\", "/").split("/") if p and p != "."]
        cur = dest_resolved
        for part in parts[:-1]:          # промежуточные каталоги
            cur = cur / part
            if cur.is_symlink():
                raise RuntimeError(
                    f"Symlink swap: промежуточный компонент {cur} — симлинк "
                    f"(архив: {name!r})"
                )
        # Target не должен быть симлинком (если уже существует)
        if target.is_symlink():
            raise RuntimeError(
                f"Symlink swap: целевой путь {target} — симлинк "
                f"(архив: {name!r})"
            )

    # Все проверки пройдены - извлечение.
    tf.extractall(dest)

def download_release(version: str, staging_root: Path) -> Path:
    """
    Скачивает tarball и checksums.sha256, верифицирует checksum.
    Возвращает путь к распакованному STAGING_ROOT (внутри staging_root).
    Бросает RuntimeError при сетевой ошибке, SystemExit(3) при mismatch.
    """
    ver_err = _validate_version(version)
    if ver_err is not None:
        raise RuntimeError(f"Некорректная версия для загрузки: {ver_err}")
    tarball_name = TARBALL_NAME.format(version=version)
    tarball_url = _RELEASE_URL_TMPL.format(
        repo=GITHUB_REPO, version=version, name=tarball_name
    )
    checksums_url = _RELEASE_URL_TMPL.format(
        repo=GITHUB_REPO, version=version, name=CHECKSUMS_NAME
    )

    staging_root.mkdir(parents=True, exist_ok=True)
    tarball_path = staging_root / tarball_name
    checksums_path = staging_root / CHECKSUMS_NAME

    # 1. checksums
    info(f"Скачиваю {CHECKSUMS_NAME}...")
    try:
        checksums_data = _http_get(checksums_url)
    except urllib.error.HTTPError as e:
        raise RuntimeError(
            f"Не удалось скачать {CHECKSUMS_NAME} (HTTP {e.code}). "
            f"Проверьте, что релиз v{version} существует и содержит этот файл."
        ) from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"Сетевая ошибка при скачивании checksums: {e.reason}") from e
    checksums_path.write_bytes(checksums_data)

    expected_hash = _parse_checksums(checksums_data, tarball_name)
    if expected_hash is None:
        raise RuntimeError(
            f"В {CHECKSUMS_NAME} нет строки для {tarball_name}"
        )

    # 2. tarball (стриминг с прогрессом)
    info(f"Скачиваю {tarball_name}...")
    try:
        _download_with_progress(tarball_url, tarball_path)
    except urllib.error.HTTPError as e:
        raise RuntimeError(
            f"Не удалось скачать tarball (HTTP {e.code}). "
            f"Проверьте, что релиз v{version} существует."
        ) from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"Сетевая ошибка при скачивании tarball: {e.reason}") from e

    # 3. верификация
    actual_hash = _sha256_file(tarball_path)
    if actual_hash != expected_hash:
        # Очистка загруженного
        try:
            tarball_path.unlink()
            checksums_path.unlink()
        except OSError:
            pass
        raise ChecksumError(
            f"Checksum mismatch для {tarball_name}: "
            f"ожидалось {expected_hash}, получено {actual_hash}"
        )
    info(C.green("Checksum: OK"))

    # 4. распаковка
    extract_dir = staging_root / f"extract-{version}"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir()
    info("Распаковываю архив...")
    with tarfile.open(tarball_path, "r:gz") as tf:
        _safe_extract_tar(tf, extract_dir)

    inner_root = extract_dir / f"MikroTik-ARMA-{version}"
    if not inner_root.exists():
        candidates = [p for p in extract_dir.iterdir() if p.is_dir()]
        if len(candidates) == 1:
            inner_root = candidates[0]
            warning(
                f"Ожидался корень MikroTik-ARMA-{version}, "
                f"используется {inner_root.name}"
            )
        else:
            raise RuntimeError(
                f"В архиве не найден корень MikroTik-ARMA-{version} "
                f"и не удалось автоопределить"
            )
    return inner_root


def _parse_checksums(data: bytes, target_name: str) -> str | None:
    """Парсит checksums.sha256, возвращает хеш для target_name.

    Поддерживает два режима sha256sum:
      - '<hash>  <filename>'  (текстовый)
      - '<hash> *<filename>'  (бинарный, ведущая '*')
    """
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # формат: <hash>  <filename> (разделитель — пробелы)
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == target_name:
            return parts[0].lower()
    return None

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_with_progress(url: str, dest: Path) -> None:
    def _do() -> None:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            total = int(resp.headers.get("Content-Length") or 0)
            downloaded = 0
            tmp = dest.with_suffix(dest.suffix + ".tmp")
            try:
                with tmp.open("wb") as f:
                    while True:
                        chunk = resp.read(1024 * 64)
                        if not chunk:
                            break
                        f.write(chunk)
                        downloaded += len(chunk)
                        if total and _VERBOSE:
                            pct = downloaded * 100 // total
                            print(
                                f"\r  {pct}% ({downloaded}/{total})",
                                end="", flush=True,
                            )
            except Exception:
                # При обрыве - не оставляет .tmp
                try:
                    tmp.unlink()
                except OSError:
                    pass
                raise
            if _VERBOSE and total:
                print()
            os.replace(tmp, dest)

    _retry(_do)

# ========== ПЛАН ОБНОВЛЕНИЯ ==========
@dataclass
class TemplateClient:
    """Один клиент template_clients: целевой файл проекта + шаблон из релиза."""
    rel: str
    template_rel: str
    rule: dict[str, Any]

@dataclass
class Plan:
    managed: list[tuple[str, dict[str, Any]]] = field(default_factory=list)       # (rel, rule)
    template_clients: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    user_owned: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    templates: dict[str, list[str]] = field(default_factory=dict)  # rel -> [шаблоны]

_WALK_CACHE: dict[Path, list[str]] = {}
_GLOB_CACHE: dict[tuple[str, str], bool] = {}
_EXCLUDED_DIRS = {".git", BACKUP_DIRNAME, STAGING_DIRNAME}

def _walk_files(root: Path, *, use_cache: bool = True) -> list[str]:
    """Все файлы под root, относительные пути с '/'.
    Не заходит в .git, backup, .arma-staging.
    """
    key = root.resolve()
    if use_cache:
        cached = _WALK_CACHE.get(key)
        if cached is not None:
            return cached

    result: list[str] = []
    root_str = str(key)
    for dirpath, dirnames, filenames in os.walk(root_str):
        # Отсекаем исключённые каталоги на входе
        dirnames[:] = [d for d in dirnames if d not in _EXCLUDED_DIRS]
        rel_dir = os.path.relpath(dirpath, root_str)
        if rel_dir == ".":
            rel_dir = ""
        for fn in filenames:
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            result.append(rel.replace(os.sep, "/"))

    if use_cache:
        _WALK_CACHE[key] = result
    return result

def _walk_cache_clear() -> None:
    """Сбрасывает кэш обхода и кэш glob-матчинга.
    Вызывать после apply/rollback/backup.
    """
    _WALK_CACHE.clear()
    _GLOB_CACHE.clear()

def _collect_managed_files(
    manifest: dict[str, Any],
    project_root: Path,
) -> list[str]:
    project_files = _walk_files(project_root)
    result: set[str] = set()

    for section in ("managed", "template_clients"):
        for kind in ("dir", "files"):
            for rule in _iter_manifest_rules(manifest, section, kind):
                pat = rule["match"]
                for rel in project_files:
                    if glob_match(rel, pat):
                        result.add(rel)
                # Шаблон из правила template_clients - managed
                tpl_pat = rule.get("template")
                if tpl_pat:
                    for rel in project_files:
                        if glob_match(rel, tpl_pat):
                            result.add(rel)

    # *.example -  область ответственности managed
    for rel in project_files:
        if rel.endswith(".example"):
            result.add(rel)

    # removed - область ответственности managed
    for pat in _iter_removed_patterns(manifest):
        for rel in project_files:
            if glob_match(rel, pat):
                result.add(rel)

    return sorted(result)

def build_plan(
    manifest: dict[str, Any],
    release_root: Path,
    project_root: Path,
) -> Plan:
    """
    Строит план: что из РЕЛИЗА будет применено к проекту согласно манифесту.
    """
    plan = Plan()

    release_files = _walk_files(release_root)
    project_files = _walk_files(project_root)

    # 1. managed: файлы РЕЛИЗА, попадающие под managed-правила
    for rel in release_files:
        res = classify_path(rel, manifest)
        if res is None:
            # *.example без явного правила - считается managed
            if rel.endswith(".example"):
                plan.managed.append((rel, {"match": rel}))
            continue
        section, rule = res
        if section == "managed":
            plan.managed.append((rel, rule))

    # 2. template_clients: один шаблон на группу.
    #    Шаблон группы подходит любому клиенту, попавшему под match,
    #    независимо от имени клиента после <prefix>-.
    for rule in _iter_manifest_rules(manifest, "template_clients", "dir"):
        dir_pattern = rule["match"]
        tpl_pattern = rule.get("template")
        if not tpl_pattern:
            continue
        release_tpls = sorted(
            rel for rel in release_files
            if glob_match(rel, tpl_pattern)
        )
        if not release_tpls:
            warning(
                f"В релизе нет шаблонов по {tpl_pattern} — "
                f"template_clients для {dir_pattern} пропущен"
            )
            continue
        if len(release_tpls) > 1:
            warning(
                f"По шаблону {tpl_pattern} найдено несколько файлов: "
                f"{release_tpls}. Использую {release_tpls[0]}"
            )
        template_rel = release_tpls[0]

        project_matches = sorted(
            rel for rel in project_files
            if glob_match(rel, dir_pattern) and not rel.endswith(".example")
        )
        for rel in project_matches:
            plan.template_clients.append(
                TemplateClient(
                    rel=rel,
                    template_rel=template_rel,
                    rule=rule,
                )
            )

    # 3. user_owned: файлы ПРОЕКТА, попадающие под user_owned (для отчёта)
    for rel in project_files:
        res = classify_path(rel, manifest)
        if res is None:
            continue
        section, rule = res
        if section == "user_owned":
            plan.user_owned.append((rel, rule))

    # 4. removed: файлы ПРОЕКТА под removed-паттернами.
    removed_pats = _iter_removed_patterns(manifest)
    if removed_pats:
        seen_removed: set[str] = set()
        ours: set[str] = set()
        for section in ("managed", "template_clients"):
            for kind in ("dir", "files"):
                for rule in _iter_manifest_rules(manifest, section, kind):
                    pat = rule["match"]
                    for rel in project_files:
                        if glob_match(rel, pat):
                            ours.add(rel)

        for pat in removed_pats:
            for rel in project_files:
                if rel in seen_removed:
                    continue
                if glob_match(rel, pat):
                    if rel not in ours:
                        warning(
                            f"removed: {rel} не входит в managed/"
                            f"template_clients - пропускается (похоже на "
                            f"пользовательский файл)"
                        )
                        seen_removed.add(rel)
                        continue
                    plan.removed.append(rel)
                    seen_removed.add(rel)

    return plan

def render_plan(plan: Plan, old_version: str, new_version: str) -> None:
    """Печатает план в формате из ТЗ."""
    info(C.bold(f"=== План обновления: v{old_version} → v{new_version} ==="))
    if _RELEASE_URL_TMPL == GITHUB_RELEASE_URL:
        info(f"Источник: github.com/{GITHUB_REPO}/releases/tag/v{new_version}")
    else:
        info(f"Источник: {_RELEASE_URL_TMPL} (env override)")
    info("")
    info(f"[managed]          overwrite: {len(plan.managed)} файлов")
    tpl_overwrite = len(plan.template_clients)
    info(
        f"[template_clients] overwrite_if_different: "
        f"{tpl_overwrite} файлов"
    )
    info(f"[user_owned]       skip: {len(plan.user_owned)} файлов")
    info(f"[removed]          delete: {len(plan.removed)} файлов")
    if plan.removed:
        for rel in plan.removed:
            info(f"  - {rel}")
    info("[manifest]         overwrite: project-manifest.yaml")

# ========== БЭКАП ==========
def _write_backup_checksums(backup_root: Path) -> None:
    """
    Пишет backup_root/manifest.sha256 - по строке на каждый файл бэкапа
    (кроме самого manifest.sha256 и state.json).
    Формат: '<sha256>  <относительный путь>' - как у sha256sum.
    """
    lines: list[str] = []
    for p in sorted(backup_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(backup_root).as_posix()
        if rel in ("manifest.sha256", "state.json"):
            continue
        try:
            digest = _sha256_file(p)
        except OSError as e:
            warning(f"Не удалось вычислить sha256 для {rel}: {e}")
            continue
        lines.append(f"{digest}  {rel}")

    manifest_path = backup_root / "manifest.sha256"
    try:
        manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        verbose(f"manifest.sha256: {len(lines)} файлов")
    except OSError as e:
        warning(f"Не удалось записать manifest.sha256: {e}")

def make_backup(
    project_root: Path,
    old_version: str,
    plan: Plan,
    old_manifest_path: Path,
    manifest: dict[str, Any],
) -> Path:
    """
    Создаёт бэкап: backup/{old_version}-{YYYY-MM-DDTHH-MM-SS}/
    Копирует managed + template_clients (существующие), VERSION, project-manifest.yaml,
    removed (перед удалением).
    """
    ts = datetime.now().strftime("%Y-%m-%dT%H-%M-%S")
    safe_version = old_version or "unknown"
    backup_root = project_root / BACKUP_DIRNAME / f"{safe_version}-{ts}"
    backup_root.mkdir(parents=True, exist_ok=False)

    # Список файлов управляемые скриптом
    state_files = _collect_managed_files(manifest, project_root)

    to_backup: set[str] = set(state_files)
    for rel, _ in plan.managed:
        to_backup.add(rel)
    for tc in plan.template_clients:
        to_backup.add(tc.rel)
    for rel in plan.removed:
        to_backup.add(rel)

    for rel in sorted(to_backup):
        src = project_root / rel
        if not src.exists():
            continue
        dst = backup_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(src, dst)
            verbose(f"backup: {rel}")
        except OSError as e:
            warning(f"Не удалось забэкапить {rel}: {e}")

    # VERSION и манифест
    version_file = project_root / "VERSION"
    if version_file.exists():
        shutil.copy2(version_file, backup_root / "VERSION")
    if old_manifest_path.exists():
        shutil.copy2(old_manifest_path, backup_root / "project-manifest.yaml")

    # manifest.sha256 - хеши всех файлов бэкапа для верификации при rollback.
    _write_backup_checksums(backup_root)

    # Фиксирует состояние проекта ДО обновления: список файлов,
    # которыми управляет скрипт. Необходим для rollback, чтобы удалить
    # файлы, появившиеся в новой версии.
    state_path = backup_root / "state.json"
    try:
        state_payload: dict[str, Any] = {
            "version": old_version,
            "timestamp": ts,
            "managed_files": state_files,
        }
        # Сохраняет сигнатуру манифеста на момент бэкапа
        state_payload["manifest_signature"] = _manifest_signature(manifest)
        state_path.write_text(
            json.dumps(state_payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        verbose(f"state.json: {len(state_files)} файлов зафиксировано")
    except OSError as e:
        warning(f"Не удалось записать state.json: {e}")

    info(C.green(f"Бэкап создан: {backup_root.relative_to(project_root)}"))
    return backup_root


# ========== ПРИМЕНЕНИЕ ==========

def _atomic_copy(src: Path, dst: Path) -> None:
    """Копирование через .tmp + os.replace.
    При ошибке .tmp удаляется, dst не трогается.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    try:
        shutil.copy2(src, tmp)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        os.replace(tmp, dst)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

def _prepare_tmp_copy(src: Path, dst: Path) -> Path:
    """Копирует src в dst.tmp, не трогая dst. Возвращает путь к .tmp."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    try:
        shutil.copy2(src, tmp)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return tmp


def apply_plan(
    plan: Plan,
    release_root: Path,
    project_root: Path,
    new_version: str,
) -> None:
    """
    Применяет план в две фазы:
      1. Все копии готовятся в .tmp рядом с целевыми файлами.
         Целевые файлы не трогаются.
      2. Все .tmp атомарно заменяют целевые (os.replace).
         Если что-то упало на фазе 2 — уже заменённые файлы
         остаются, но VERSION и project-manifest.yaml ещё старые,
         поэтому повторный --apply безопасен (идемпотентность).

    Бросает OSError при ошибке записи.
    """
    # --- Фаза 1: подготовка .tmp ---
    # Список (tmp, dst, description) для фазы 2.
    staged: list[tuple[Path, Path, str]] = []

    def _stage(src: Path, dst: Path, desc: str) -> None:
        tmp = _prepare_tmp_copy(src, dst)
        staged.append((tmp, dst, desc))

    try:
        # managed
        for rel, _ in plan.managed:
            src = release_root / rel
            dst = project_root / rel
            if not src.exists():
                warning(f"В релизе нет {rel} - пропуск")
                continue
            _stage(src, dst, f"managed: {rel}")

        # template_clients
        for tc in plan.template_clients:
            src = release_root / tc.template_rel
            dst = project_root / tc.rel
            if not src.exists():
                warning(
                    f"Шаблон {tc.template_rel} отсутствует в релизе - "
                    f"пропуск {tc.rel}"
                )
                continue
            # Сравнение с текущим: если совпадает - не копирует
            try:
                if dst.exists() and dst.read_bytes() == src.read_bytes():
                    verbose(f"template_clients: {tc.rel} — актуален")
                    continue
            except OSError:
                pass
            _stage(src, dst, f"template_clients: {tc.rel}")
    except Exception:
        # Чистка всех подготовленных .tmp
        for tmp, _dst, _desc in staged:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    # --- Фаза 2: атомарная замена ---
    applied: list[str] = []
    try:
        for tmp, dst, desc in staged:
            os.replace(tmp, dst)
            applied.append(desc)
            verbose(desc)
    except Exception as e:
        # Чистим оставшиеся .tmp
        for tmp, _dst, _desc in staged[len(applied):]:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        if applied:
            warning(
                f"Применение прервано после {len(applied)} из {len(staged)} "
                f"файлов. Уже применённые файлы остались в проекте. "
                f"VERSION и project-manifest.yaml НЕ обновлены."
            )
            for desc in applied:
                warning(f"  применено: {desc}")
        raise

    # --- Фаза 3: removed ---
    # Удалять только после успешного применения файлов.
    for rel in plan.removed:
        p = project_root / rel
        if p.exists():
            try:
                p.unlink()
                verbose(f"removed: {rel}")
            except OSError as e:
                warning(f"Не удалось удалить {rel}: {e}")
        else:
            warning(f"removed: {rel} не найден (уже удалён?)")

    # --- Фаза 4: VERSION и манифест ---
    _write_atomic(project_root / "VERSION", new_version + "\n")

    src_manifest = release_root / "project-manifest.yaml"
    if src_manifest.exists():
        _atomic_copy(src_manifest, project_root / "project-manifest.yaml")
        verbose("project-manifest.yaml синхронизирован с релизом")
    else:
        warning(
            "В релизе нет project-manifest.yaml — "
            "манифест проекта не обновлён"
        )

def _write_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


# ========== ОТКАТ ==========
def _prune_empty_dirs(root: Path) -> None:
    """
    Удаляет пустые директории под root (кроме .git, backup, .arma-staging).
    Используется после rollback, чтобы не оставлять пустые каталоги
    от удалённых файлов.
    """
    protected = {".git", BACKUP_DIRNAME, STAGING_DIRNAME}
    for p in sorted(root.rglob("*"), reverse=True):
        if not p.is_dir():
            continue
        if p.name in protected:
            continue
        try:
            if not any(p.iterdir()):
                p.rmdir()
                verbose(f"pruned empty dir: {p.relative_to(root)}")
        except OSError:
            pass

def rollback(project_root: Path, timestamp: str | None) -> None:
    """
    Восстанавливает файлы из бэкапа и удаляет файлы, появившиеся
    в новой версии (которых не было в state.json бэкапа).
    """
    backup_root = find_backup(project_root, timestamp)
    info(C.bold(f"=== Откат из {backup_root.relative_to(project_root)} ==="))

    # 1. Загрузка manifest.sha256 (если есть) - для верификации.
    backup_checksums: dict[str, str] = {}
    checksums_path = backup_root / "manifest.sha256"
    if checksums_path.exists():
        try:
            for line in checksums_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    backup_checksums[parts[-1]] = parts[0].lower()
        except OSError as e:
            warning(f"Не удалось прочитать manifest.sha256: {e}")
    else:
        warning(
            "В бэкапе нет manifest.sha256 - верификация файлов пропущена"
        )

    # 2. Восстанавливает файлы из бэкапа (кроме служебных).
    restored = 0
    mismatched = 0
    service_files = {"state.json", "manifest.sha256"}
    for p in backup_root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(backup_root).as_posix()
        if rel in service_files:
            continue

        # Верификация: если есть хеш — сверяем.
        if backup_checksums:
            expected = backup_checksums.get(rel)
            if expected is None:
                warning(
                    f"Файл {rel} отсутствует в manifest.sha256 — "
                    f"восстанавление без проверки"
                )
            else:
                try:
                    actual = _sha256_file(p)
                except OSError as e:
                    warning(f"Не удалось прочитать {rel}: {e}")
                    actual = None
                if actual is not None and actual != expected:
                    mismatched += 1
                    warning(
                        f"Checksum mismatch для {rel} в бэкапе: "
                        f"ожидалось {expected}, получено {actual}. "
                        f"Файл повреждён, восстанавливлён как есть."
                    )

        dst = project_root / rel
        try:
            _atomic_copy(p, dst)
            restored += 1
            verbose(f"restored: {rel}")
        except OSError as e:
            warning(f"Не удалось восстановить {rel}: {e}")

    info(C.green(f"Восстановлено файлов: {restored}"))

    # 3. Удаление файлов, появившихся в новой версии.
    #    Использует список из state.json (если имеется), иначе, пропуск.
    state_path = backup_root / "state.json"
    removed = 0
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            old_files = set(state.get("managed_files") or [])
        except (OSError, json.JSONDecodeError) as e:
            warning(f"Не удалось прочитать state.json: {e}")
            old_files = None

        if old_files is not None:
            # Кандидаты на удаление - файлы, которые сейчас в проекте
            # и попадают под managed/template_clients/removed
            # по манифесту из бэкапа (или по текущему - если манифеста нет).
            backup_manifest_path = backup_root / "project-manifest.yaml"
            backup_manifest = load_manifest(backup_manifest_path)

            if backup_manifest is None:
                # Fallback 1: в state.json могла быть сохранена сигнатура
                # манифеста на момент бэкапа
                saved_sig = state.get("manifest_signature")
                if isinstance(saved_sig, dict):
                    backup_manifest = _manifest_from_signature(saved_sig)
                    verbose(
                        "В бэкапе нет project-manifest.yaml — "
                        "область ответственности восстановлена из "
                        "manifest_signature в state.json"
                    )
                else:
                    # Fallback 2: использует текущий манифест проекта.
                    current_manifest_path = project_root / "project-manifest.yaml"
                    backup_manifest = load_manifest(current_manifest_path)
                    if backup_manifest is not None:
                        warning(
                            "В бэкапе нет project-manifest.yaml и нет "
                            "manifest_signature в state.json — "
                            "используется ТЕКУЩИЙ манифест проекта "
                            "(область ответственности может быть неточной)"
                        )

            if backup_manifest is None:
                warning(
                    "Не найден project-manifest.yaml ни в бэкапе, "
                    "ни в проекте - невозможно определить область "
                    "ответственности, удаление новых файлов пропущено"
                )
            else:
                current_managed = _collect_managed_files(
                    backup_manifest, project_root
                )
                for rel in current_managed:
                    if rel in old_files:
                        continue
                    p = project_root / rel
                    if not p.exists():
                        continue
                    try:
                        p.unlink()
                        removed += 1
                        warning(f"removed (new in update): {rel}")
                    except OSError as e:
                        warning(f"Не удалось удалить {rel}: {e}")
                _prune_empty_dirs(project_root)
    else:
        warning(
            "В бэкапе нет state.json - удаление файлов, "
            "появившихся в новой версии, пропущено"
        )

    if removed:
        warning(
            f"Откат удалил {removed} файл(ов) из новой версии. "
            f"Если среди них были ваши собственные файлы - "
            f"восстановите их из бэкапа вручную."
        )
    info(C.green(f"Удалено новых файлов: {removed}"))


    if mismatched:
        warning(
            f"Откат завершён, но {mismatched} файл(ов) в бэкапе "
            f"повреждены (checksum mismatch) — они восстановлены "
            f"как есть. Проверьте целостность проекта."
        )
    else:
        info("Откат завершён.")

# ========== CLI ==========

_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]*$")
_BACKUP_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2})$")

def _backup_sort_key(p: Path) -> tuple[str, float]:
    """Ключ сортировки бэкапа: (timestamp из имени, mtime).
    timestamp - в формате, лексикографически сравнимом (ISO-like).
    Если имя не распарсилось - пустая строка, тогда решает mtime.
    """
    m = _BACKUP_TS_RE.search(p.name)
    ts = m.group(1) if m else ""
    try:
        mtime = p.stat().st_mtime
    except OSError:
        mtime = 0.0
    return (ts, mtime)

def find_backup(project_root: Path, timestamp: str | None) -> Path:
    """Находит бэкап по timestamp (или последний)."""
    backups = project_root / BACKUP_DIRNAME
    if not backups.exists():
        raise RuntimeError(f"Директория бэкапов не найдена: {backups}")
    candidates = sorted(
        [p for p in backups.iterdir() if p.is_dir()],
        key=_backup_sort_key,
        reverse=True,
    )
    if not candidates:
        raise RuntimeError("Бэкапов нет")
    if timestamp:
        for p in candidates:
            if p.name == timestamp or p.name.endswith(f"-{timestamp}"):
                return p
        raise RuntimeError(f"Бэкап с timestamp {timestamp} не найден")
    return candidates[0]

def _validate_version(version: str) -> str | None:
    """
    Проверяет, что версия безопасна для использования в URL и путях.
    Возвращает None, если версия корректна, иначе текст ошибки.
    """
    if not version:
        return "версия не может быть пустой"
    if not _VERSION_RE.match(version):
        return (
            f"недопустимая версия {version!r}: разрешены только "
            f"буквы, цифры, '.', '_', '-' (первый символ — буква или цифра)"
        )
    if ".." in version or version.startswith("."):
        return f"недопустимая версия {version!r}: содержат '..' или начинается с '.'"
    return None

def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Обновлятор проекта MikroTik-ARMA",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    g = p.add_mutually_exclusive_group()
    g.add_argument("--plan", action="store_true", help="dry-run (по умолчанию)")
    g.add_argument("--apply", action="store_true", help="применить обновление")
    g.add_argument("--rollback", action="store_true", help="откат из бэкапа")
    p.add_argument("--version", help="целевая версия (по умолчанию — последняя с GitHub)")
    p.add_argument("--to", dest="to_ts", help="timestamp бэкапа для --rollback")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    global _VERBOSE, _PROJECT_ROOT

    args = parse_args(argv)
    if args.no_color or not sys.stdout.isatty():
        C.enabled = False
    _VERBOSE = args.verbose

    if sys.platform != "linux":
        error(f"Поддерживается только Linux (обнаружено: {sys.platform})")
        return EXIT_ENV

    if sys.version_info < (3, 10):
        error(f"Требуется Python 3.10+, обнаружено {sys.version.split()[0]}")
        return EXIT_ENV

    try:
        _PROJECT_ROOT = _find_project_root(_SCRIPT_PATH.parent)
    except RuntimeError as e:
        error(str(e))
        return EXIT_ENV

    if str(_PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(_PROJECT_ROOT))

    # --- endpoint'ы релиза (env -> прод-дефолт) ---
    _configure_endpoints()

    # --- rollback ---
    if args.rollback:
        try:
            rollback(_PROJECT_ROOT, args.to_ts)
            return EXIT_OK
        except RuntimeError as e:
            error(str(e))
            return EXIT_CRITICAL
        finally:
            _walk_cache_clear()

    # --- читает локальное состояние ---
    local_version = read_version(_PROJECT_ROOT / "VERSION")
    manifest_path = _PROJECT_ROOT / "project-manifest.yaml"
    local_manifest = load_manifest(manifest_path)

    if local_version is None:
        warning(
            "Файл VERSION не найден - предполагается устаревшая версия < v1.0.0"
        )
        if local_manifest and isinstance(local_manifest.get("release_manifest"), str):
            local_version = local_manifest["release_manifest"]
        else:
            local_version = "0.0.0"
    if local_manifest is None:
        warning(
            "Локальный project-manifest.yaml не найден - "
            "правила будут взяты из манифеста релиза"
        )

    # --- целевая версия ---
    target_version = args.version
    if not target_version:
        try:
            target_version = get_latest_version()
        except RuntimeError as e:
            error(f"Не удалось получить последнюю версию: {e}")
            return EXIT_ENV

    # --- валидация целевой версии ---
    ver_err = _validate_version(target_version)
    if ver_err is not None:
        error(f"Некорректный --version: {ver_err}")
        return EXIT_ENV

    # --- идемпотентность ---
    # Работает и для --plan, и для --apply: если версия уже актуальна
    if local_version == target_version:
        info(C.green(f"Уже используется актуальная v{local_version} — no-op"))
        return EXIT_OK

    # --- проверка существования релиза ---
    try:
        if not release_exists(target_version):
            error(
                f"Релиз v{target_version} не обнаружен. "
                f"Проверьте номер версии или используйте --version без аргумента, "
                f"чтобы взять последнюю."
            )
            return EXIT_ENV
    except RuntimeError as e:
        error(str(e))
        return EXIT_ENV

    # --- скачивание ---
    staging_root = _PROJECT_ROOT / STAGING_DIRNAME / target_version
    exit_code = EXIT_OK
    try:
        try:
            release_root = download_release(target_version, staging_root)
        except ChecksumError as e:
            error(str(e))
            return EXIT_CHECKSUM
        except RuntimeError as e:
            error(str(e))
            return EXIT_CRITICAL

        # --- манифест релиза ---
        release_manifest = load_manifest(release_root / "project-manifest.yaml")
        if release_manifest is None:
            error("В релизе нет project-manifest.yaml — не могу применить")
            return EXIT_CRITICAL

        # Источник истины для плана - манифест релиза.
        effective_manifest = release_manifest

        # Диагностика расхождений: если локальный манифест есть и правила
        # отличаются - предупреждаем
        if local_manifest is not None:
            _warn_manifest_diff(local_manifest, release_manifest)

        # --- план ---
        plan = build_plan(effective_manifest, release_root, _PROJECT_ROOT)
        render_plan(plan, local_version, target_version)

        backup_root: Path | None = None
        try:
            if not args.apply:
                info("")
                info(C.yellow("Режим --plan: изменения не вносились."))
                return EXIT_OK

            # --- бэкап и применение ---
            try:
                backup_root = make_backup(
                    _PROJECT_ROOT, local_version, plan, manifest_path,
                    local_manifest if local_manifest is not None else release_manifest,
                )
                apply_plan(plan, release_root, _PROJECT_ROOT, target_version)
            except OSError as e:
                error(f"Ошибка применения: {e}")
                if backup_root is not None:
                    error(
                        f"Бэкап сохранён: {backup_root.relative_to(_PROJECT_ROOT)}. "
                        f"Запустите --rollback --to {backup_root.name} для отката."
                    )
                exit_code = EXIT_CRITICAL
            except Exception as e:
                error(f"Непредвиденная ошибка: {e}")
                if backup_root is not None:
                    error(
                        f"Бэкап: {backup_root.relative_to(_PROJECT_ROOT)}. "
                        f"Запустите --rollback --to {backup_root.name}."
                    )
                exit_code = EXIT_CRITICAL

            if exit_code == EXIT_OK:
                info("")
                info(C.green(f"Обновление до v{target_version} завершено."))
                info(C.green(f"Запустите скрипт scripts/helper/check_configs.py для сверки рабочей и эталонной конфигурации."))
            return exit_code
        finally:
            _walk_cache_clear()
    finally:
        # Очистка staging всегда, независимо от исхода (включая ранние return)
        try:
            if staging_root.exists():
                shutil.rmtree(staging_root)
        except OSError as e:
            warning(f"Не удалось удалить staging {staging_root}: {e}")

if __name__ == "__main__":
    sys.exit(main())
