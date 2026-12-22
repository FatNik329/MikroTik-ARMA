"""
Ядро функционала для всех скриптов ip_analyst-*
Содержит всю общую логику обработки IP и ASN
"""
import ipaddress
import json
import logging
import os
import yaml
import maxminddb
import numpy as np
from pathlib import Path
from collections import defaultdict
from typing import List, Dict, Set, Optional, Tuple, Any
from datetime import datetime, timedelta
from functools import lru_cache

def validate_file_path(file_path: str, file_description: str) -> str:
    """Проверяет существование файла и возвращает абсолютный путь"""
    if not os.path.isabs(file_path):
        file_path = os.path.abspath(file_path)

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"{file_description} не найден: {file_path}")

    if not os.path.isfile(file_path):
        raise IsADirectoryError(f"{file_description} не является файлом: {file_path}")

    return file_path

def validate_directory(dir_path: str, dir_description: str, logger=None) -> str:
    """Проверяет существование директории, при необходимости создаёт её и возвращает абсолютный путь"""
    if logger is None:
        logger = logging.getLogger(__name__)

    if not os.path.isabs(dir_path):
        dir_path = os.path.abspath(dir_path)

    if os.path.exists(dir_path) and not os.path.isdir(dir_path):
        raise NotADirectoryError(f"{dir_description} не является директорией: {dir_path}")

    if not os.path.exists(dir_path):
        os.makedirs(dir_path, exist_ok=True)
        logger.info(f"{dir_description} создана: {dir_path}")

    return dir_path

@lru_cache(maxsize=None)
def is_bogon_ip(ip_str: str) -> bool:
    """Проверяет, является ли IP приватным/служебным (BOGON). Кэшируется."""
    try:
        ip = ipaddress.IPv4Address(ip_str)
        return (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved)
    except Exception:
        return True

@lru_cache(maxsize=4096)
def _parse_last_seen(s: str) -> Optional[datetime]:
    """
    Парсит строку даты формата '%Y-%m-%d %H:%M:%S' в datetime.
    Кэшируется: даты в JSON/YAML часто повторяются.
    Возвращает None при ошибке парсинга.
    """
    try:
        return datetime.strptime(s, '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return None

def load_ip_lists_from_paths(paths_input, days_threshold=None, logger=None) -> Tuple[str, Set[str]]:
    """
    Загружает все TXT, JSON и YAML файлы из указанных путей.
    Пути могут быть как директориями, так и отдельными файлами.
    Поддерживаемые форматы:
    - TXT: простой список IP, по одному на строку
    - JSON: структура с 'addresses' и 'last_seen' для каждого IP (генерируется через get_IP_Connections-*.py)
    - YAML/YML: формат results-dns.yaml с разделами categories->ipv4->historical

    Возвращает:
    - имя для использования (или из output_filename или объединенное)
    - объединённое множество всех IP
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    all_ips = set()

    if isinstance(days_threshold, str) and days_threshold.lower() == 'none':
        days_threshold = None
    elif isinstance(days_threshold, int):
        days_threshold = days_threshold
    else:
        days_threshold = None

    if isinstance(paths_input, str):
        paths = [paths_input]
    else:
        paths = paths_input

    # Фильтрация по времени
    threshold_date = None
    if days_threshold is not None:
        threshold_date = datetime.now() - timedelta(days=days_threshold)
        logger.info(f"Применена фильтрация по времени: исключаются IP старше {days_threshold} дней")

    def _process_file(file_path: str, filename: str) -> None:
        """Обрабатывает один файл и обновляет all_ips."""
        # Обработка TXT файлов
        if filename.endswith('.txt'):
            try:
                with open(file_path, 'r') as f:
                    ips = {line.strip() for line in f if line.strip()}
                    all_ips.update(ips)
                    logger.info(f"Загружен TXT файл {filename}: {len(ips)} IP-адресов")
            except Exception as e:
                logger.warning(f"Не удалось загрузить TXT файл {filename}: {e}")
            return

        # Обработка JSON файлов
        elif filename.endswith('.json'):
            try:
                with open(file_path, 'r') as f:
                    data = json.load(f)

                addresses = data.get('addresses', {})

                if days_threshold is not None:
                    filtered_ips = set()
                    for ip, ip_data in addresses.items():
                        last_seen_str = ip_data.get('last_seen')
                        if last_seen_str:
                            last_seen_date = _parse_last_seen(last_seen_str)
                            if last_seen_date is None:
                                # Ошибка парсинга
                                filtered_ips.add(ip)
                            elif last_seen_date >= threshold_date:
                                filtered_ips.add(ip)
                        else:
                            filtered_ips.add(ip)

                    all_ips.update(filtered_ips)
                    logger.info(f"Загружен JSON файл {filename}: {len(filtered_ips)} IP-адресов (после фильтрации по времени)")
                else:
                    ips_from_json = set(addresses.keys())
                    all_ips.update(ips_from_json)
                    logger.info(f"Загружен JSON файл {filename}: {len(ips_from_json)} IP-адресов")
            except Exception as e:
                logger.warning(f"Не удалось загрузить JSON файл {filename}: {e}")
            return

        # Обработка YAML/YML файлов
        elif filename.endswith(('.yaml', '.yml')):
            try:
                with open(file_path, 'r') as f:
                    data = yaml.safe_load(f)

                if 'categories' in data:
                    all_historical_ips = set()

                    for category_name, category_data in data['categories'].items():
                        for domain_name, domain_info in category_data.items():
                            ipv4_data = domain_info.get('ipv4', {})
                            historical_ips = ipv4_data.get('historical', {})

                            if days_threshold is not None:
                                filtered_ips = set()
                                for ip, last_seen_str in historical_ips.items():
                                    if last_seen_str:
                                        last_seen_date = _parse_last_seen(last_seen_str)
                                        if last_seen_date is None:
                                            # Ошибка парсинга
                                            filtered_ips.add(ip)
                                        elif last_seen_date >= threshold_date:
                                            filtered_ips.add(ip)
                                    else:
                                        filtered_ips.add(ip)

                                all_historical_ips.update(filtered_ips)

                            else:
                                ips_from_yaml = set(historical_ips.keys())
                                all_historical_ips.update(ips_from_yaml)

                    all_ips.update(all_historical_ips)

                    if days_threshold is not None:
                        logger.info(f"Загружен YAML файл {filename}: {len(all_historical_ips)} IP-адресов из historical (после фильтрации по времени)")
                    else:
                        logger.info(f"Загружен YAML файл {filename}: {len(all_historical_ips)} IP-адресов из historical")
                else:
                    logger.warning(f"YAML файл {filename} имеет нестандартную структуру")
            except Exception as e:
                logger.warning(f"Не удалось загрузить YAML файл {filename}: {e}")
            return

    # Обработка каждого пути
    processed_paths = []
    for path in paths:
        try:
            abs_path = os.path.abspath(path)

            if os.path.isfile(abs_path):
                # Одиночный файл
                processed_paths.append(abs_path)
                filename = os.path.basename(abs_path)
                _process_file(abs_path, filename)

            elif os.path.isdir(abs_path):
                # Директория — обрабатывает все поддерживаемые файлы внутри
                processed_paths.append(abs_path)

                for filename in os.listdir(abs_path):
                    file_path = os.path.join(abs_path, filename)
                    if not os.path.isfile(file_path):
                        continue
                    _process_file(file_path, filename)

            else:
                raise FileNotFoundError(f"Путь не найден: {abs_path}")

        except Exception as e:
            logger.error(f"Ошибка загрузки из пути {path}: {e}")
            continue

    # Определение имени для использования
    if not processed_paths:
        logger.warning("Не обработано ни одного пути")
        return "unknown", all_ips

    if len(processed_paths) > 1:
        # Если среди путей есть директории — использует текущий basename;
        name_parts = []
        for p in processed_paths:
            if os.path.isdir(p):
                name_parts.append(os.path.basename(p))
            else:
                name_parts.append(Path(p).stem)
        combined_name = "_".join(name_parts)
        logger.info(f"Объединено {len(processed_paths)} путей: {combined_name}")
        return combined_name, all_ips
    else:
        p = processed_paths[0]
        if os.path.isdir(p):
            dir_name = os.path.basename(p)
        else:
            dir_name = Path(p).stem
        return dir_name, all_ips

def load_dns_ips(file_path: str, logger=None) -> Set[str]:
    """Загружает все IPv4 адреса из YAML файла с DNS записями (новая структура)"""
    if logger is None:
        logger = logging.getLogger(__name__)

    if file_path.lower() == 'none':
        logger.info("DNS фильтрация отключена (установлено 'none')")
        return set()

    try:
        abs_path = validate_file_path(file_path, "DNS YAML файл")
        with open(abs_path, 'r') as f:
            data = yaml.safe_load(f)

        ip_set = set()
        total_loaded = 0

        categories = data.get('categories', {})
        logger.debug(f"Найдено категорий DNS: {len(categories)}")

        for category_name, category in categories.items():
            category_count = 0
            for domain, domain_data in category.items():
                ipv4_data = domain_data.get('ipv4', {})
                historical_ips = ipv4_data.get('historical', {})

                # Только (ipv4) из historical
                if historical_ips:
                    ip_set.update(historical_ips.keys())
                    category_count += len(historical_ips)

            logger.debug(f"Категория '{category_name}': {category_count} IP-адресов")
            total_loaded += category_count

        logger.info(f"Всего загружено DNS IP-адресов из historical: {total_loaded}")
        logger.info(f"Уникальных DNS IP-адресов: {len(ip_set)}")

        if ip_set:
            sample_ips = list(ip_set)[:5]
            logger.debug(f"Примеры загруженных DNS IP: {sample_ips}")

        return ip_set

    except Exception as e:
        logger.error(f"Ошибка загрузки DNS YAML файла: {e}")
        raise

def load_asn_mmdb(file_path: str, logger=None) -> maxminddb.Reader:
    """Загружает MMDB базу данных ASN"""
    if logger is None:
        logger = logging.getLogger(__name__)

    try:
        abs_path = validate_file_path(file_path, "ASN MMDB файл")
        reader = maxminddb.open_database(abs_path)
        logger.info(f"MMDB база ASN загружена: {abs_path}")
        return reader
    except Exception as e:
        logger.error(f"Ошибка загрузки MMDB файла: {e}")
        raise

def get_asn_info(ip: str, mmdb_reader: maxminddb.Reader, field_mapping: Optional[Dict[str, Any]] = None, logger=None) -> Optional[Dict[str, Any]]:
    """
    Получает информацию об ASN для IP из MMDB базы.
    Использует field_mapping для определения названий полей.
    Возвращает словарь с ключами: 'asn', 'org', 'country'
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    try:
        # Проверка, на приватный IP
        ip_obj = ipaddress.IPv4Address(ip)
        if ip_obj.is_private:
            # Для приватных IP возвращает специальную метку
            return {
                'asn': 'ASPRIVATE',
                'org': 'Private Network',
                'country': 'XX'
            }

        # Запрос к MMDB базе
        result = mmdb_reader.get(ip_obj.compressed)

        if not result:
            logger.debug(f"Для публичного IP {ip} не найдена информация в MMDB")
            return {
                'asn': 'ASUNKNOWN',
                'org': 'Unknown',
                'country': 'XX'
            }

        # Определяет имена полей через маппинг или использует стандартные
        if field_mapping:
            asn_key = field_mapping.get('asn', {}).get('source_field', 'asn')
            org_key = field_mapping.get('org', {}).get('source_field', 'org')
            country_key = field_mapping.get('country_code', {}).get('source_field', 'country_code')
        else:
            asn_key = 'asn'
            org_key = 'org'
            country_key = 'country_code'

        # Извлекает данные с учетом маппинга полей
        asn_info = {
            'asn': result.get(asn_key, 'ASUNKNOWN'),
            'org': result.get(org_key, 'Unknown'),
            'country': result.get(country_key, 'XX')
        }

        # Если ASN не начинается с "AS", добавит префикс
        if asn_info['asn'] != 'ASUNKNOWN' and not asn_info['asn'].startswith('AS'):
            asn_info['asn'] = f"AS{asn_info['asn']}"

        # Очистка названия организации
        if ',' in asn_info['org']:
            asn_info['org'] = asn_info['org'].split(',')[0]

        return asn_info

    except Exception as e:
        logger.debug(f"Ошибка получения ASN для IP {ip}: {e}")
        return {
            'asn': 'ASUNKNOWN',
            'org': 'Unknown',
            'country': 'XX'
        }

def process_ips_with_mmdb(
    ips: List[str],
    mmdb_reader: maxminddb.Reader,
    asn_include: Optional[List[str]] = None,
    asn_exclude: Optional[List[str]] = None,
    country_include: Optional[List[str]] = None,
    country_exclude: Optional[List[str]] = None,
    prefix_size=None,
    field_mapping: Optional[Dict[str, Any]] = None,
    logger=None
) -> Tuple[Dict[Tuple[str, str, str], Dict[str, Any]], List[str], Dict[str, int]]:
    """
    Обрабатывает IP-адреса с использованием MMDB базы.
    Возвращает:
    - словарь {(asn, org, country): {'prefixes': Dict[префикс: List[IP]], 'total_ips': int}}
      (ТОЛЬКО IP, прошедшие фильтры)
    - список IP без найденной ASN информации
    - словарь с подсчетом IP по ASN {asn: count} (ВСЕ IP, независимо от фильтров)
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    asn_group_map = defaultdict(lambda: {'prefixes': defaultdict(list), 'total_ips': 0})
    no_asn_ips = []
    asn_counter_all = defaultdict(int)

    for ip in ips:
        asn_info = get_asn_info(ip, mmdb_reader, field_mapping)

        if not isinstance(asn_info, dict):
            no_asn_ips.append(ip)
            asn_counter_all['ASUNKNOWN'] += 1
            continue

        asn = asn_info['asn']
        country = asn_info['country']

        asn_counter_all[asn] += 1

        skip_filtered = False

        if asn_include:
            if asn not in asn_include:
                skip_filtered = True

        if asn_exclude:
            if asn in asn_exclude:
                skip_filtered = True

        # Если указаны страны в country_include
        if country_include:
            if country not in country_include:
                skip_filtered = True

        # Если указаны страны в country_exclude
        if country_exclude:
            if country in country_exclude:
                skip_filtered = True

        if asn == 'ASPRIVATE':
            skip_filtered = True

        # Если IP не проходит фильтры, пропускает его для asn_group_map
        if skip_filtered:
            continue

        # Определяет префикс (/24 для IPv4)
        ip_obj = ipaddress.IPv4Address(ip)
        #prefix = ipaddress.IPv4Network(f"{ip_obj}/24", strict=False)
        prefix = ipaddress.IPv4Network(f"{ip_obj}/{prefix_size}", strict=False)

        # Группирует по ASN, Org, Country (только IP, прошедшие фильтры)
        key = (asn_info['asn'], asn_info['org'], asn_info['country'])
        asn_group_map[key]['prefixes'][prefix].append(ip)
        asn_group_map[key]['total_ips'] += 1

    return dict(asn_group_map), no_asn_ips, dict(asn_counter_all)

def build_asn_index(
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]]
) -> Dict[str, Dict[str, Any]]:
    """
    Строит индекс asn -> {org, country, prefix_count, total_ips_in_map}
    за один проход по asn_group_map. Заменяет повторные линейные поиски.
    """
    index: Dict[str, Dict[str, Any]] = {}
    for (asn, org, country), data in asn_group_map.items():
        index[asn] = {
            'org': org,
            'country': country,
            'prefix_count': len(data['prefixes']),
            'total_ips_in_map': data['total_ips'],
        }
    return index

def get_asn_info_from_map(
    asn: str,
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]]
) -> Tuple[str, str]:
    """
    Находит организацию и страну для ASN в asn_group_map.
    Возвращает (org, country) или ("Unknown", "XX") если не найдено.

    Примечание: для массовых вызовов использовать build_asn_index() —
    эта функция выполняет линейный поиск O(N).
    """
    for (map_asn, org, country), _ in asn_group_map.items():
        if map_asn == asn:
            return org, country
    return "Unknown", "XX"

def generate_rsc_content_mmdb(
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]],
    no_asn_ips: List[str],
    list_name: str,
    prefix_threshold: int,
    exclude_non_aggregated_ips: bool = False,
    logger=None
) -> str:
    """Генерирует содержимое .rsc файла"""
    if logger is None:
        logger = logging.getLogger(__name__)

    lines = ['/ip firewall address-list']
    threshold = prefix_threshold

    private_ip_count_total = 0
    filtered_asn_count = 0
    excluded_ips_count = 0  # Для подсчета исключенных IP

    # Обрабатывает IP с ASN информацией
    for (asn, org, country), data in asn_group_map.items():
        # BOGON Filtering
        if asn == 'ASPRIVATE':
            for ips in data['prefixes'].values():
                private_ip_count_total += len(ips)
            filtered_asn_count += 1
            continue

        comment_base = f"{asn}:{org}:{country}"

        for prefix, ips in data['prefixes'].items():
            public_ips = [ip for ip in ips if not is_bogon_ip(ip)]

            if not public_ips:
                private_ip_count_total += len(ips)
                continue
            elif len(public_ips) >= threshold:
                lines.append(
                    f'add address={prefix} list={list_name} '
                    f'comment="{comment_base} -> IP={len(public_ips)}"'
                )
            else:
                # Исключает одиночные IP -> exclude_non_aggregated_ips: true
                if exclude_non_aggregated_ips:
                    excluded_ips_count += len(public_ips)
                    private_ip_count_total += (len(ips) - len(public_ips))
                    continue

                # Добавление отдельных публичных IP
                for ip in public_ips:
                    lines.append(
                        f'add address={ip} list={list_name} '
                        f'comment="{comment_base} -> {prefix}"'
                    )

            private_ip_count_total += (len(ips) - len(public_ips))

    # Обработка IP без ASN информации
    private_ip_count_no_asn = 0
    if not exclude_non_aggregated_ips:
        for ip in no_asn_ips:
            if not is_bogon_ip(ip):
                lines.append(f'add address={ip} list={list_name}')
            else:
                private_ip_count_no_asn += 1
    else:
        # При исключении - подсчитывает приватные
        for ip in no_asn_ips:
            if is_bogon_ip(ip):
                private_ip_count_no_asn += 1
        excluded_ips_count += (len(no_asn_ips) - private_ip_count_no_asn)

    if private_ip_count_total > 0 or private_ip_count_no_asn > 0:
        logger.info(f"Отфильтровано Bogon IP из RSC: {private_ip_count_total + private_ip_count_no_asn}")

    if filtered_asn_count > 0:
        logger.info(f"Пропущено групп с ASPRIVATE: {filtered_asn_count}")

    if exclude_non_aggregated_ips and excluded_ips_count > 0:
        logger.info(f"Исключено одиночных публичных IP (не достигших порога {threshold}): {excluded_ips_count}")

    return '\n'.join(lines)

def print_detailed_asn_statistics(
    asn_counter_all: Dict[str, int],
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]],
    total_ips_processed: int,
    asn_include: Optional[List[str]] = None,
    logger=None
) -> None:
    """
    Выводит детальную статистику по ASN с количеством и процентами
    в формате: {ASN}:{Организация}:{Страна} -> {Количество} (%)
    Использует ВСЕ IP (asn_counter_all), а не только отфильтрованные
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    if not asn_counter_all:
        logger.info("Нет данных по ASN для статистики")
        return

    logger.info("\n=== ДЕТАЛЬНАЯ СТАТИСТИКА ПО ASN ===")

    # Создание списка для сортировки с информацией об организации и стране
    stats_list = []
    total_counted_ips = 0

    asn_index = build_asn_index(asn_group_map)

    for asn, count in asn_counter_all.items():
        if asn == 'ASUNKNOWN':
            org, country = "Unknown", "XX"
        else:
            entry = asn_index.get(asn)
            if entry:
                org, country = entry['org'], entry['country']
            else:
                org, country = "Unknown", "XX"
        stats_list.append((asn, org, country, count))
        total_counted_ips += count

    # Сортирует по количеству IP
    stats_list.sort(key=lambda x: x[3], reverse=True)

    # Фильтрует только указанные ASN, если фильтр активен
    if asn_include:
        stats_list = [(asn, org, country, count) for asn, org, country, count in stats_list if asn in asn_include]
        logger.info(f"Показаны только ASN из фильтра ({len(asn_include)} шт.):")

    # Выводит статистику
    total_shown = sum(count for _, _, _, count in stats_list)

    for asn, org, country, count in stats_list:
        percentage = (count / total_ips_processed) * 100 if total_ips_processed > 0 else 0
        org_short = org[:50] + "..." if len(org) > 50 else org

        # Поиск данных в asn_index (только для ASN, прошедших фильтрацию)
        entry = asn_index.get(asn)
        if entry:
            prefix_count = entry['prefix_count']
            total_ips_in_map = entry['total_ips_in_map']
        else:
            prefix_count = 0
            total_ips_in_map = 0

        if prefix_count > 0:
            avg_per_prefix = total_ips_in_map / prefix_count
            logger.info(
                f"  {asn}:{org_short}:{country} -> {count} IP ({percentage:.2f}%) | "
                f"Префиксы: {prefix_count} (в среднем: {avg_per_prefix:.2f} IP на префикс)"
            )
        else:
            logger.info(f"  {asn}:{org_short}:{country} -> {count} IP ({percentage:.2f}%)")

    # Если есть ASN не показанные из-за фильтра
    if asn_include and total_shown < total_ips_processed:
        other_count = total_ips_processed - total_shown
        other_percentage = (other_count / total_ips_processed) * 100
        logger.info(f"  Остальные ASN: {other_count} IP ({other_percentage:.2f}%)")

    logger.info(f"Всего обработано IP: {total_ips_processed}")
    logger.info(f"Всего учтено в статистике ASN: {total_counted_ips} IP")

def print_geo_statistics(
    asn_counter_all: Dict[str, int],
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]],
    total_ips_processed: int,
    logger=None
) -> None:
    """
    Выводит статистику по геолокациям (странам) на основе ВСЕХ IP
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    if not asn_counter_all:
        return


    country_stats = defaultdict(lambda: {'asn_set': set(), 'ip_count': 0})


    asn_index = build_asn_index(asn_group_map)

    for asn, count in asn_counter_all.items():
        if asn == 'ASUNKNOWN':
            country = 'XX'
            org = 'Unknown'
        else:
            entry = asn_index.get(asn)
            if entry:
                org, country = entry['org'], entry['country']
            else:
                org, country = 'Unknown', 'XX'

        country_stats[country]['asn_set'].add(asn)
        country_stats[country]['ip_count'] += count

    if not country_stats:
        return

    logger.info("\n=== ДЕТАЛЬНАЯ СТАТИСТИКА ASN GEO ===")

    for country in country_stats:
        country_stats[country]['asn_count'] = len(country_stats[country]['asn_set'])

    # Сортирует по количеству IP (по убыванию)
    sorted_countries = sorted(
        country_stats.items(),
        key=lambda x: x[1]['ip_count'],
        reverse=True
    )

    for country, stats in sorted_countries:
        ip_percentage = (stats['ip_count'] / total_ips_processed) * 100 if total_ips_processed > 0 else 0
        # Процент ASN от общего количества уникальных ASN
        total_unique_asn = len(asn_counter_all) - (1 if 'ASUNKNOWN' in asn_counter_all else 0)
        asn_percentage = (stats['asn_count'] / total_unique_asn) * 100 if total_unique_asn > 0 else 0

        logger.info(
            f"  {country}: {stats['asn_count']} ASN "
            f"({stats['ip_count']} IP, {ip_percentage:.1f}% от IP) "
            f"[{asn_percentage:.1f}% от ASN]"
        )

    logger.info(f"Всего стран: {len(country_stats)}")
    logger.info(f"Всего уникальных ASN: {total_unique_asn}")

def calculate_recommended_thresholds(
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]]
) -> Dict[str, int]:
    """
    Рассчитывает адаптивные рекомендации для prefix_threshold:
    - compact: 25-й процентиль, но минимум 2
    - precise: 75-й процентиль, но минимум на 2 больше compact и минимум 3
    - balance: округлённая медиана между compact и precise
    """
    prefix_counts = []
    for data in asn_group_map.values():
        for ips in data['prefixes'].values():
            prefix_counts.append(len(ips))

    if not prefix_counts:
        return {"compact": 2, "balance": 3, "precise": 5}

    arr = np.array(prefix_counts)
    p25 = int(np.percentile(arr, 25))
    p50 = int(np.percentile(arr, 50))
    p75 = int(np.percentile(arr, 75))
    p90 = int(np.percentile(arr, 90))

    # Минимальная агрегация: 2 IP
    compact = max(2, p25)

    # Precise: используем p75 или p90, но c гарантией выше compact
    precise_candidate = max(p75, p90)
    precise = max(compact + 2, precise_candidate, 3)  # минимум на 2 больше compact

    mean_ips = round(float(np.mean(arr)))
    balance = max(compact + 1, min(precise - 1, mean_ips))
    if balance == compact:
        balance = compact + 1 if precise > compact + 1 else compact

    return {
        "compact": compact,
        "balance": balance,
        "precise": precise
    }

def generate_json_report(
    asn_group_map: Dict[Tuple[str, str, str], Dict[str, Any]],
    no_asn_ips: List[str],
    asn_counter_all: Dict[str, int],
    config: Dict[str, Any],
    script_name: str,
    output_filename_base: str,
    prefix_threshold: int,
    prefix_size: int = 24,
    exclude_non_aggregated_ips: bool = False,
    logger=None
) -> Dict[str, Any]:
    """
    Генерация детального JSON отчета со всей иерархией данных
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    try:
        meta = {
            "generated_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "script_name": script_name,
            "output_filename": f"{output_filename_base}-ipv4.rsc",
            "report_filename": f"{output_filename_base}-report.json",
            "parameters": {
                "ip_list_dir": config.get('ip_list_dir'),
                "dns_file_filter": config.get('dns_file_filter'),
                "remove_last_seen": config.get('remove_last_seen'),
                "asn_include": config.get('asn_include'),
                "asn_exclude": config.get('asn_exclude'),
                "country_include": config.get('country_include'),
                "country_exclude": config.get('country_exclude'),
                "prefix_threshold": prefix_threshold,
                "exclude_non_aggregated_ips": exclude_non_aggregated_ips,
                "prefix_size": prefix_size,
                "report_generation": config.get('report_generation', False)
            }
        }

        total_ips_in_map = sum(data['total_ips'] for data in asn_group_map.values())
        aggregated_prefixes = sum(
            1 for data in asn_group_map.values()
            for ips in data['prefixes'].values()
            if len(ips) >= prefix_threshold
        )
        individual_prefixes = sum(
            1 for data in asn_group_map.values()
            for ips in data['prefixes'].values()
            if len(ips) < prefix_threshold
        )

        statistics = {
            "total_ips_processed": total_ips_in_map + len(no_asn_ips),
            "ips_with_asn_processed": total_ips_in_map,
            "ips_no_asn": len(no_asn_ips),
            "unique_asns": len(asn_group_map),
            "total_prefixes": aggregated_prefixes + individual_prefixes,
            "aggregated_prefixes": aggregated_prefixes,
            "individual_prefixes": individual_prefixes,
            "prefix_threshold_applied": prefix_threshold,
            "exclude_non_aggregated_ips": exclude_non_aggregated_ips
        }

        # === Предрасчёт по префиксам (один проход) ===
        # Для каждого ASN: список (prefix, public_ips, aggregated)
        # public_ips — только не-BOGON; aggregated — прошёл ли порог
        excluded_ips_count = 0  # Подсчёт исключенных IP (считается здесь один раз)
        total_bogon_filtered = 0  # Общий счётчик BOGON

        asn_public_prefixes_cache: Dict[str, List[Tuple[Any, List[str], bool]]] = {}

        for (asn, org, country), data in asn_group_map.items():
            if asn == 'ASPRIVATE':
                for ips in data['prefixes'].values():
                    total_bogon_filtered += len(ips)
                continue

            public_entries: List[Tuple[Any, List[str], bool]] = []
            for prefix, ips in data['prefixes'].items():
                public_ips = [ip for ip in ips if not is_bogon_ip(ip)]
                total_bogon_filtered += (len(ips) - len(public_ips))

                if not public_ips:
                    continue

                if exclude_non_aggregated_ips and len(public_ips) < prefix_threshold:
                    excluded_ips_count += len(public_ips)
                    continue

                aggregated = len(public_ips) >= prefix_threshold
                public_entries.append((prefix, public_ips, aggregated))

            if public_entries:
                asn_public_prefixes_cache[asn] = public_entries

        # Подготовка GEO распределения с детализацией по ASN
        geo_distribution = {}

        for (asn, org, country), data in asn_group_map.items():
            # Пропускает ASPRIVATE
            if asn == 'ASPRIVATE':
                continue

            public_entries = asn_public_prefixes_cache.get(asn, [])
            if not public_entries:
                continue

            if country not in geo_distribution:
                geo_distribution[country] = {
                    "asn_count": 0,
                    "ip_count": 0,
                    "prefix_count": 0,
                    "asns": []
                }

            asn_public_ips = 0
            asn_public_prefixes = 0
            prefixes_info = []

            for prefix, public_ips, aggregated in public_entries:
                asn_public_ips += len(public_ips)
                asn_public_prefixes += 1
                prefixes_info.append({
                    "network": str(prefix),
                    "ip_count": len(public_ips),
                    "aggregated": aggregated,
                    "ips": sorted(public_ips)
                })

            geo_distribution[country]["asn_count"] += 1
            geo_distribution[country]["ip_count"] += asn_public_ips
            geo_distribution[country]["prefix_count"] += asn_public_prefixes

            asn_info = {
                "asn": asn,
                "org": org,
                "ip_count": asn_public_ips,
                "prefix_count": asn_public_prefixes,
                "prefixes": prefixes_info
            }
            geo_distribution[country]["asns"].append(asn_info)

        # Сортировка ASN внутри каждой страны по количеству IP
        for country in geo_distribution:
            geo_distribution[country]["asns"].sort(key=lambda x: x["ip_count"], reverse=True)

        # Иерархия данных (ASN → Prefixes → IPs)
        asn_hierarchy = []

        for (asn, org, country), data in asn_group_map.items():
            # Пропуск ASPRIVATE
            if asn == 'ASPRIVATE':
                continue

            public_entries = asn_public_prefixes_cache.get(asn, [])
            if not public_entries:
                continue

            asn_entry = {
                "asn": asn,
                "org": org,
                "country": country,
                "total_ips": 0,
                "prefix_count": 0,
                "prefixes": []
            }

            for prefix, public_ips, aggregated in public_entries:
                prefix_entry = {
                    "network": str(prefix),
                    "ip_count": len(public_ips),
                    "aggregated": aggregated,
                    "ips": sorted(public_ips)
                }
                asn_entry["prefixes"].append(prefix_entry)
                asn_entry["total_ips"] += len(public_ips)

            asn_entry["prefix_count"] = len(asn_entry["prefixes"])
            asn_entry["prefixes"].sort(key=lambda x: x["ip_count"], reverse=True)
            asn_hierarchy.append(asn_entry)

        unprocessed_ips_list = []
        no_asn_excluded_count = 0

        if exclude_non_aggregated_ips:
            # При exclude_non_aggregated_ips: true - исключает ВСЕ no_asn_ips
            for ip in no_asn_ips:
                if is_bogon_ip(ip):
                    total_bogon_filtered += 1
                else:
                    excluded_ips_count += 1
                    no_asn_excluded_count += 1
        else:
            for ip in no_asn_ips:
                if not is_bogon_ip(ip):
                    unprocessed_ips_list.append(ip)
                else:
                    total_bogon_filtered += 1

        # Статистика фильтрации
        if total_bogon_filtered > 0 and logger:
            logger.info(f"Отфильтровано Bogon IP из JSON отчета: {total_bogon_filtered}")

        if exclude_non_aggregated_ips and excluded_ips_count > 0:
            logger.info(f"Исключено одиночных публичных IP (не достигших порога {prefix_threshold}): {excluded_ips_count}")

        # Сортировка ASN по количеству IP
        asn_hierarchy.sort(key=lambda x: x["total_ips"], reverse=True)

        # Необработанные IP (без ASN)
        unprocessed_ips = {
            "no_asn": sorted(unprocessed_ips_list),
            "count": len(unprocessed_ips_list)
        }

        # Сводка по всем ASN (включая отфильтрованные)
        asn_index = build_asn_index(asn_group_map)
        all_asn_summary = []

        for asn, count in asn_counter_all.items():
            entry = asn_index.get(asn)
            if entry:
                org = entry['org']
                country = entry['country']
            else:
                org = "Unknown"
                country = "XX"

            # Определяет, попал ли ASN в финальный RSC после всех фильтров
            in_final_rsc = asn in asn_public_prefixes_cache

            all_asn_summary.append({
                "asn": asn,
                "org": org,
                "country": country,
                "total_ips": count,
                "in_final_rsc": in_final_rsc
            })

        # Сортировка по количеству IP
        all_asn_summary.sort(key=lambda x: x["total_ips"], reverse=True)

        # === ПОДГОТОВКА СВОДНОЙ СТАТИСТИКИ (из логов) ===
        summary = {
            "detailed_asn_statistics": [],
            "geo_statistics": [],
            "key_metrics": {}
        }

        # 1. Детальная статистика по ASN (аналогично логам)
        if asn_counter_all:
            # Фильтрует только ASN из asn_group_map
            filtered_asn_stats = []
            for (asn, org, country), data in asn_group_map.items():
                # Пропускает ASPRIVATE
                if asn == 'ASPRIVATE':
                    continue

                total_count = asn_counter_all.get(asn, 0)

                public_entries = asn_public_prefixes_cache.get(asn, [])
                if not public_entries:
                    continue

                prefix_count = len(public_entries)
                ip_count_in_map = sum(len(public_ips) for _, public_ips, _ in public_entries)

                # Рассчет среднего IP на префикс
                avg_per_prefix = ip_count_in_map / prefix_count if prefix_count > 0 else 0

                asn_stat = {
                    "asn": asn,
                    "org": org[:50] + "..." if len(org) > 50 else org,
                    "country": country,
                    "total_ips": total_count,
                    "prefixes_in_rsc": prefix_count,
                    "avg_ips_per_prefix": round(avg_per_prefix, 2),
                    "in_final_rsc": True
                }
                filtered_asn_stats.append(asn_stat)

            # Сортирует по количеству IP
            filtered_asn_stats.sort(key=lambda x: x["total_ips"], reverse=True)
            summary["detailed_asn_statistics"] = filtered_asn_stats

        # 2. Статистика по странам (GEO)
        if geo_distribution:
            geo_stats = []
            for country, data in geo_distribution.items():
                # Получает список ASN для этой страны (только те, что попали в RSC)
                asn_list = [asn_info["asn"] for asn_info in data["asns"]]

                geo_stat = {
                    "country": country,
                    "asn_count": data["asn_count"],
                    "ip_count": data["ip_count"],
                    "prefix_count": data["prefix_count"],
                    "asns": asn_list[:10],  # Только первые 10 ASN
                    "total_asns": len(asn_list)
                }
                geo_stats.append(geo_stat)

            # Сортировка по количеству IP
            geo_stats.sort(key=lambda x: x["ip_count"], reverse=True)
            summary["geo_statistics"] = geo_stats

        # 3. Ключевые метрики (корректирует с учетом исключенных IP)
        ips_in_final_rsc = sum(data['total_ips'] for data in asn_hierarchy) + len(unprocessed_ips_list)

        summary["key_metrics"] = {
            "total_ips_processed": statistics["total_ips_processed"],
            "ips_in_final_rsc": ips_in_final_rsc,
            "ips_excluded_by_threshold": excluded_ips_count + no_asn_excluded_count,
            "unique_asns_in_rsc": len(asn_hierarchy),
            "unique_countries": len(geo_distribution),
            "aggregation_efficiency": {
                "total_prefixes": statistics["total_prefixes"],
                "aggregated_prefixes": statistics["aggregated_prefixes"],
                "aggregation_ratio": round(statistics["aggregated_prefixes"] / statistics["total_prefixes"] * 100, 1)
                    if statistics["total_prefixes"] > 0 else 0,
                "prefix_threshold": prefix_threshold
            }
        }

        # Сборка финального отчета:
        report = {
            "meta": meta,
            "summary": summary,
            "statistics": statistics,
            "geo_distribution": geo_distribution,
            "asn_hierarchy": asn_hierarchy,
            "unprocessed_ips": unprocessed_ips,
            "all_asn_summary": all_asn_summary,
            "aggregation_info": {
                "threshold": prefix_threshold,
                "exclude_non_aggregated_ips": exclude_non_aggregated_ips,
                "description": f"Префиксы с {prefix_threshold}+ IP агрегируются в /{prefix_size} сети" +
                              (" Одиночные IP исключены из RSC и отчета." if exclude_non_aggregated_ips else "")
            }
        }

        return report

    except Exception as e:
        logger.error(f"Ошибка при генерации JSON отчета: {e}")
        raise

def save_json_report(report_data: Dict[str, Any], output_path: Path, logger=None):
    """Сохранение JSON отчета в файл"""
    if logger is None:
        logger = logging.getLogger(__name__)

    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2)
        logger.debug(f"JSON отчет сохранен: {output_path}")
    except Exception as e:
        logger.error(f"Ошибка при сохранении JSON отчета: {e}")
        raise

def load_mmdb_mapping(file_path: str, logger=None) -> Optional[Dict[str, Any]]:
    """Загружает файл маппинга полей MMDB базы"""
    if logger is None:
        logger = logging.getLogger(__name__)

    if not file_path or file_path.lower() == 'none':
        logger.info("Использование стандартных полей MMDB базы")
        return None

    try:
        abs_path = validate_file_path(file_path, "Файл маппинга MMDB")
        with open(abs_path, 'r') as f:
            mapping = json.load(f)

        logger.info(f"Файл маппинга MMDB загружен: {abs_path}")

        # Извлекает только mapping для удобства использования
        field_mapping = mapping.get('field_mapping', {})

        # Проверяем наличие обязательных полей
        required_fields = ['asn', 'country_code']
        for field in required_fields:
            if field not in field_mapping:
                logger.warning(f"В маппинге отсутствует обязательное поле: {field}")

        return field_mapping

    except Exception as e:
        logger.warning(f"Не удалось загрузить файл маппинга {file_path}: {e}")
        logger.info("Будут использованы стандартные поля MMDB базы")
        return None

class IpAnalystCore:
    def __init__(self, config: Dict[str, Any], script_name: str = None):
       self.config = config
       self.script_name = script_name if script_name else Path(__file__).stem
       self.field_mapping = None

       # Получает логгер для ядра
       self.logger = logging.getLogger(self.script_name)

    def run(self) -> None:
        """Основной метод, который выполняет всю логику"""
        self.logger.info(f"\n=== Запуск {self.script_name} - аналитик IP адресов ===")

        try:
            # Получает все значения из конфига
            config = self.config

            ip_list_dir = config['ip_list_dir']
            dns_yaml_path = config['dns_file_filter']
            as_mmdb_path = config['asn_db_file']
            output_dir = config['output_dir']
            remove_last_seen = config['remove_last_seen']
            country_include_raw = config['country_include']
            country_exclude_raw = config.get('country_exclude', 'none')
            output_filename_config = config['output_filename']
            asn_include_raw = config['asn_include']
            asn_exclude_raw = config.get('asn_exclude', 'none')
            prefix_threshold = config['prefix_threshold']
            prefix_size = config.get('prefix_size', 24)
            mapping_file_raw = config.get('mapping_file_path', 'none')

            # Преобразование параметров:
            if not isinstance(prefix_size, int) or prefix_size < 16 or prefix_size > 32:
                self.logger.warning(f"Неверное значение prefix_size: {prefix_size}, должно быть 16-32. Используется значение по умолчанию 24")
                prefix_size = 24

            # Обработка asn_include
            asn_include = None
            if isinstance(asn_include_raw, str) and asn_include_raw.lower() == 'none':
                asn_include = None
            elif isinstance(asn_include_raw, list) and len(asn_include_raw) == 0:
                asn_include = None
            else:
                asn_include = asn_include_raw

            # Обработка asn_exclude
            asn_exclude = None
            if isinstance(asn_exclude_raw, str) and asn_exclude_raw.lower() == 'none':
                asn_exclude = None
            elif isinstance(asn_exclude_raw, list) and len(asn_exclude_raw) == 0:
                asn_exclude = None
            else:
                asn_exclude = asn_exclude_raw

            # Обработка country_include
            country_include = None
            if isinstance(country_include_raw, str) and country_include_raw.lower() == 'none':
                country_include = None
            elif isinstance(country_include_raw, list) and len(country_include_raw) == 0:
                country_include = None
            else:
                country_include = country_include_raw

            # Обработка country_exclude
            country_exclude = None
            if isinstance(country_exclude_raw, str) and country_exclude_raw.lower() == 'none':
                country_exclude = None
            elif isinstance(country_exclude_raw, list) and len(country_exclude_raw) == 0:
                country_exclude = None
            else:
                country_exclude = country_exclude_raw

            # Обработка mapping_file_path
            mapping_file_path = None
            if isinstance(mapping_file_raw, str):
                mapping_file_path = mapping_file_raw
            elif isinstance(mapping_file_raw, list):
                if len(mapping_file_raw) > 0:
                    mapping_file_path = mapping_file_raw[0]
                else:
                    mapping_file_path = 'none'
            else:
                mapping_file_path = 'none'

            ip_dirs_str = ip_list_dir if isinstance(ip_list_dir, str) else ', '.join(ip_list_dir)
            self.logger.info(f"Используемые пути и параметры:\n"
                           f"- Директории с IP списками: {ip_dirs_str}\n"
                           f"- DNS фильтр: {'Отключен' if dns_yaml_path.lower() == 'none' else dns_yaml_path}\n"
                           f"- ASN MMDB база: {as_mmdb_path}\n"
                           f"- Файл маппинга полей: {'Стандартные поля' if mapping_file_path.lower() == 'none' else mapping_file_path}\n"
                           f"- Выходная директория: {output_dir}\n"
                           f"- Имя выходного файла/листа: {output_filename_config if output_filename_config != 'none' else 'По имени директории'}\n"
                           f"- Включение ASN: {asn_include if asn_include else 'Отключен'}\n"
                           f"- Исключение ASN: {asn_exclude if asn_exclude and len(asn_exclude) > 0 else 'Отключено'}\n"
                           f"- Включение стран: {country_include if country_include else 'Отключен'}\n"
                           f"- Исключение стран: {country_exclude if country_exclude and len(country_exclude) > 0 else 'Отключено'}\n"
                           f"- Фильтр по времени: {f'{remove_last_seen} дней (применяется к JSON/YAML файлам)' if remove_last_seen is not None else 'Отключен'}\n"
                           f"- Генерация отчета: {'Включена' if config.get('report_generation', False) else 'Отключена'}\n"
                           f"- Порог агрегации префиксов (prefix_threshold): {prefix_threshold}\n"
                           f"- Размер префикса для агрегации (prefix_size): /{prefix_size}\n"
                           f"- Исключение неагрегированных IP: {'Включено' if config.get('exclude_non_aggregated_ips', False) else 'Отключено'}\n")


            # Загрузка файла маппинга
            self.logger.info("Загрузка файла маппинга полей MMDB...")
            self.field_mapping = load_mmdb_mapping(mapping_file_path, self.logger)

            # Загрузка данных из одного или нескольких путей
            self.logger.info("Загрузка исходных IP-адресов...")

            dir_name, all_source_ips = self.load_ip_lists_from_paths(ip_list_dir)

            if not all_source_ips:
                self.logger.error("Нет IP-адресов для обработки")
                return

            self.logger.info(f"Всего загружено IP-адресов из всех файлов: {len(all_source_ips)}")

            self.logger.info("Загрузка MMDB базы ASN...")
            mmdb_reader = self.load_asn_mmdb(as_mmdb_path)

            try:
                # Логика фильтрации DNS
                if dns_yaml_path.lower() == 'none':
                    self.logger.info("DNS фильтрация отключена - используются все исходные IP-адреса")
                    unique_ips = all_source_ips
                else:
                    self.logger.info("Загрузка DNS записей...")
                    dns_ips = self.load_dns_ips(dns_yaml_path)
                    unique_ips = all_source_ips - dns_ips
                    self.logger.info(f"Найдено {len(unique_ips)} уникальных IP-адресов")
    
                if not unique_ips:
                    self.logger.warning("Нет уникальных IP-адресов для обработки")
                    return
    
                # Обработка IP с MMDB
                self.logger.info("Обработка IP-адресов с MMDB...")
                asn_group_map, no_asn_ips, asn_counter = self.process_ips_with_mmdb(
                    sorted(unique_ips),
                    mmdb_reader,
                    asn_include,
                    asn_exclude,
                    country_include,
                    country_exclude,
                    prefix_size,
                    self.field_mapping
                )
    
                # Статистика
                total_with_asn = sum(data['total_ips'] for data in asn_group_map.values())
                common_prefixes = sum(
                    1 for data in asn_group_map.values()
                    for ips in data['prefixes'].values()
                    if len(ips) >= prefix_threshold
                )
    
                self.logger.info(
                    f"Итоговая статистика:\n"
                    f"- IP с найденной ASN информацией: {total_with_asn}\n"
                    f"- IP без ASN информации: {len(no_asn_ips)}\n"
                    f"- Уникальных ASN: {len(asn_group_map)}\n"
                    f"- Префиксов для агрегации (>= {prefix_threshold} IP): {common_prefixes}"
                )
    
                # Вызов функций статистики:
                self.print_detailed_asn_statistics(
                    asn_counter_all=asn_counter,
                    asn_group_map=asn_group_map,
                    total_ips_processed=len(unique_ips),
                    asn_include=asn_include
                )
    
                self.print_geo_statistics(
                    asn_counter_all=asn_counter,
                    asn_group_map=asn_group_map,
                    total_ips_processed=len(unique_ips)
                )

                recommended = self.calculate_recommended_thresholds(asn_group_map)

                # Сбор всех prefix_counts для распределения
                prefix_counts = []
                for _, data in asn_group_map.items():
                    for ips in data['prefixes'].values():
                        prefix_counts.append(len(ips))

                self.logger.info(f"=== РЕКОМЕНДАЦИИ ПО АГРЕГАЦИИ ===")
                self.logger.info(f"Проанализировано префиксов /24: {len(prefix_counts)}")

                if prefix_counts:
                    avg_per_prefix = sum(prefix_counts) / len(prefix_counts)
                    self.logger.info(f"Среднее количество IP в префиксе /24: {avg_per_prefix:.2f}")

                    # Вывод рекомендаций
                    self.logger.info(f"Баланс (компактность + точность): {recommended['balance']}")
                    self.logger.info(f"Макс. компактность листа (агрегировать всё возможное): {recommended['compact']}")
                    self.logger.info(f"Макс. точность листа (только насыщенные префиксы): {recommended['precise']}")

                    distr_info = []
                    for threshold in [1, 2, 3, 5, 10]:
                        count_above = sum(1 for c in prefix_counts if c >= threshold)
                        percentage = (count_above / len(prefix_counts)) * 100
                        distr_info.append(f"{threshold}+: {count_above} преф. ({percentage:.1f}%)")
                    self.logger.debug(f"Распределение префиксов по количеству IP: {', '.join(distr_info)}")

                if output_filename_config and output_filename_config.lower() != 'none':
                    # Использовать заданное имя из конфига для файла И для листа
                    list_name = output_filename_config
                    output_filename_base = output_filename_config
                else:
                    # Использовать автоматически определенное имя
                    list_name = dir_name
                    output_filename_base = dir_name

                # Подготовка выходного файла
                output_filename = f"{output_filename_base}-ipv4.rsc"
                output_path = os.path.join(self.validate_directory(output_dir, "Выходная директория"), output_filename)

                self.logger.info(f"Имя листа в RSC: {list_name}")
                self.logger.info(f"Имя выходного файла: {output_filename}")

                self.logger.info(f"Создание файла {output_filename} с листом '{list_name}'...")

                content = self.generate_rsc_content_mmdb(
                    asn_group_map,
                    no_asn_ips,
                    list_name
                )

            finally:
                mmdb_reader.close()

            with open(output_path, 'w') as f:
                f.write(content)

            self.logger.info(f"Файл {output_path} успешно создан")
            # === ГЕНЕРАЦИЯ ОТЧЕТА (если report_generation: true) ===
            if config.get('report_generation', False):
                try:
                    self.logger.info("Генерация детального JSON отчета...")

                    report_data = generate_json_report(
                        asn_group_map=asn_group_map,
                        no_asn_ips=no_asn_ips,
                        asn_counter_all=asn_counter,
                        config={**config, 'field_mapping': self.field_mapping},
                        script_name=self.script_name,
                        output_filename_base=output_filename_base,
                        prefix_threshold=prefix_threshold,
                        exclude_non_aggregated_ips=config.get('exclude_non_aggregated_ips', False),
                        prefix_size=prefix_size,
                        logger=self.logger
                    )

                    # Сохранение отчета
                    report_filename = f"{output_filename_base}-report.json"
                    report_path = os.path.join(output_dir, report_filename)
                    save_json_report(report_data, Path(report_path), self.logger)

                    # Краткая статистика по отчету
                    stats = report_data['statistics']
                    self.logger.info(
                        f"Отчет создан: {report_path}\n"
                        f"  - Обработано IP: {stats['total_ips_processed']}\n"
                        f"  - Уникальных ASN: {stats['unique_asns']}\n"
                        f"  - Префиксов /24: {stats['total_prefixes']}\n"
                        f"  - Агрегировано префиксов: {stats['aggregated_prefixes']}"
                    )

                except Exception as e:
                    self.logger.warning(f"Не удалось сгенерировать отчет: {e}")

            self.logger.info("=== Скрипт успешно завершен ===")

        except Exception as e:
            self.logger.error(f"Критическая ошибка: {e}", exc_info=True)
            raise

    def load_asn_mmdb(self, file_path: str) -> maxminddb.Reader:
        return load_asn_mmdb(file_path, self.logger)

    def load_dns_ips(self, file_path: str) -> Set[str]:
        return load_dns_ips(file_path, self.logger)

    def process_ips_with_mmdb(self, ips, mmdb_reader, asn_include=None, asn_exclude=None, country_include=None, country_exclude=None, prefix_size=None, field_mapping=None):
        if prefix_size is None:
            prefix_size = self.config.get('prefix_size', 24)

        mapping_to_use = field_mapping if field_mapping is not None else self.field_mapping

        return process_ips_with_mmdb(
            ips, mmdb_reader, asn_include, asn_exclude,
            country_include, country_exclude, prefix_size,
            mapping_to_use, self.logger
        )

    def validate_directory(self, dir_path: str, dir_description: str) -> str:
        return validate_directory(dir_path, dir_description, self.logger)

    def load_ip_lists_from_paths(self, paths_input):
        days_threshold = self.config.get('remove_last_seen')
        return load_ip_lists_from_paths(paths_input, days_threshold, self.logger)

    def generate_rsc_content_mmdb(self, asn_group_map, no_asn_ips, list_name):
        prefix_threshold = self.config['prefix_threshold']
        exclude_non_aggregated_ips = self.config.get('exclude_non_aggregated_ips', False)
        return generate_rsc_content_mmdb(
            asn_group_map, no_asn_ips, list_name, prefix_threshold,
            exclude_non_aggregated_ips,
            self.logger
        )

    def print_detailed_asn_statistics(self, asn_counter_all, asn_group_map,
                                     total_ips_processed, asn_include=None):
        return print_detailed_asn_statistics(
            asn_counter_all, asn_group_map, total_ips_processed, asn_include, self.logger
        )

    def print_geo_statistics(self, asn_counter_all, asn_group_map, total_ips_processed):
        return print_geo_statistics(asn_counter_all, asn_group_map, total_ips_processed, self.logger)

    def calculate_recommended_thresholds(self, asn_group_map):
        return calculate_recommended_thresholds(asn_group_map)
