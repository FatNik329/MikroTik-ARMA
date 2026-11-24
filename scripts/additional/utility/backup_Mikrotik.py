#!/usr/bin/env python3
import paramiko
import logging
from pathlib import Path
from datetime import datetime
import sys
import socket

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

# ===== Настройка логирования =====
script_name = Path(__file__).stem

log_filename = f"{script_name}.log"
log_path = Path(f'logs/additional/backup_Mikrotik/{log_filename}')
log_path.parent.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[logging.FileHandler(log_path), logging.StreamHandler()],
    force=True,
)
logging.getLogger("paramiko").setLevel(logging.WARNING)


# Модули core/
## Определение конфигурации и параметров
from core.maintenance.config_manager import get_config
CONFIG = get_config(script_name)

log_filename = f"{script_name}.log"
log_path = Path(f'logs/additional/backup_Mikrotik/{log_filename}')
log_path.parent.mkdir(parents=True, exist_ok=True)

# Уровень логирования Paramiko
logging.getLogger("paramiko").setLevel(logging.WARNING)


# ===== КОД СКРИПТА =====

class MikroTikBackup:
    def __init__(self, host, username, password, port=22, backup_path="./backups",
                 ssh_timeout=30, command_export="/export terse"):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.backup_path = Path(backup_path)
        self.ssh_timeout = ssh_timeout
        self.command_export = command_export
        self.ssh_client = None
        self.device_name = None

    def connect(self):
        """Установка SSH подключения к устройству"""
        try:
            self.ssh_client = paramiko.SSHClient()
            self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            logging.info(f"Подключение к {self.host}:{self.port}")
            self.ssh_client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=self.ssh_timeout,
                look_for_keys=False,
                allow_agent=False
            )
            return True

        except paramiko.AuthenticationException:
            logging.warning(f"Ошибка авторизации на устройстве {self.host}")
            return False
        except paramiko.SSHException as e:
            logging.warning(f"SSH ошибка на {self.host}: {str(e)}")
            return False
        except socket.timeout:
            logging.warning(f"Timeout подключения к {self.host}")
            return False
        except Exception as e:
            logging.warning(f"Ошибка при подключении к {self.host}: {str(e)}")
            return False

    def get_device_name(self):
        """Получение имени устройства"""
        try:
            stdin, stdout, stderr = self.ssh_client.exec_command(':local DeviceName [/system identity get name]; :put $DeviceName')
            device_name = stdout.read().decode('utf-8').strip()

            if device_name:
                self.device_name = device_name
                logging.info(f"Имя устройства {self.host}: {device_name}")
                return True
            else:
                logging.warning(f"Не удалось получить имя устройства {self.host}")
                self.device_name = f"unknown_{self.host.replace('.', '_')}"
                return True

        except Exception as e:
            logging.error(f"Ошибка при получении имени устройства {self.host}: {str(e)}")
            self.device_name = f"error_{self.host.replace('.', '_')}"
            return False

    def is_valid_backup(self, file_path):
        """Проверка валидности бэкап-файла"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                first_lines = [f.readline().strip() for _ in range(6)]

            # Проверяем характерные признаки RSC файла MikroTik
            valid_indicators = [
                any('by RouterOS' in line for line in first_lines),  # версия ОС
                any('software id =' in line for line in first_lines),  # ID ПО
                any('serial number =' in line for line in first_lines) # серийный номер
            ]

            logging.debug(f"Проверка файла {file_path}:")
            logging.debug(f"  - by RouterOS: {valid_indicators[0]}")
            logging.debug(f"  - software id: {valid_indicators[1]}")
            logging.debug(f"  - serial number: {valid_indicators[2]}")

            # ВСЕ три условия должны быть True
            is_valid = all(valid_indicators)

            if is_valid:
                logging.debug(f"Бэкап валиден: обнаружены характерные признаки RouterOS")
            else:
                logging.error(f"Бэкап невалиден - отсутствуют характерные признаки RouterOS")
                logging.debug(f"Первые строки файла: {first_lines}")

            return is_valid

        except Exception as e:
            logging.error(f"Ошибка при проверке файла {file_path}: {str(e)}")
            return False

    def export_configuration(self):
        """Экспорт конфигурации устройства"""
        try:
            logging.info(f"Экспорт конфигурации {self.host}")

            # Выполнение команды export
            stdin, stdout, stderr = self.ssh_client.exec_command(self.command_export)
            config_data = stdout.read().decode('utf-8')

            if not config_data:
                logging.error(f"Пустой ответ от устройства {self.host}")
                return False

            # Создание директории для бэкапов с именем устройства
            device_backup_path = self.backup_path / self.device_name
            device_backup_path.mkdir(parents=True, exist_ok=True)

            # Формирование имени файла в зависимости от режима
            if BACKUP_MODE == "only":
                filename = f"{self.device_name}.rsc"
            else:  # режим "tmps"
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"{self.device_name}_{timestamp}.rsc"

            file_path = device_backup_path / filename

            # Сохранение конфигурации в файл
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(config_data)

            # Проверка валидности бэкапа
            if self.is_valid_backup(file_path):
                logging.info(f"Конфигурация сохранена и проверена: {file_path}")
                return True
            else:
                logging.error(f"Бэкап файл невалиден: {file_path}")
                return False

        except Exception as e:
            logging.error(f"Ошибка при экспорте конфигурации {self.host}: {str(e)}")
            return False

    def backup(self):
        """Основной метод выполнения бэкапа"""
        logging.info(f"--- Начало бэкапа устройства {self.host} ---")

        if not self.connect():
            return False

        try:
            if not self.get_device_name():
                return False

            if not self.export_configuration():
                return False

            return True

        finally:
            self.disconnect()

    def disconnect(self):
        """Закрытие SSH подключения"""
        if self.ssh_client:
            self.ssh_client.close()
            logging.info(f"Отключение от {self.host}")


def main():
    """Основная функция скрипта"""
    logging.info("\n=== Запуск %s - резервное копирование MikroTik (RSC) ===", script_name)

    # ===== Чтение параметров из YAML-конфигурации =====
    default_username = CONFIG.get('default_username', 'MyUsername')
    default_password = CONFIG.get('default_password', 'MyPasswordUser')
    ssh_timeout = CONFIG.get('ssh_timeout', 30)
    default_port = CONFIG.get('default_port', 22)
    special_credentials = CONFIG.get('special_credentials', {}) or {}
    devices = CONFIG.get('devices', []) or []
    backup_path = CONFIG.get('backup_path', '/ARMA/MikroTik-Backup')
    backup_mode = CONFIG.get('backup_mode', 'only')
    command_export = CONFIG.get('command_export', '/export terse')

    # Для использования в export_configuration() (BACKUP_MODE как глобальная)
    global BACKUP_MODE
    BACKUP_MODE = backup_mode

    logging.info(f"Количество устройств для бэкапа: {len(devices)}")
    logging.info(f"Путь сохранения бэкапов: {backup_path}")
    logging.info(f"Режим бэкапа: {backup_mode}")
    logging.info(f"Команда экспорта: {command_export}")

    successful_backups = 0
    failed_backups = 0

    for device_ip in devices:
        try:
            # Проверяет, есть ли индивидуальные учетные данные для устройства
            if device_ip in special_credentials:
                creds = special_credentials[device_ip]
                username = creds[0]
                password = creds[1]
                port = creds[2] if len(creds) > 2 else default_port
                logging.info(f"Используются индивидуальные учетные данные для {device_ip} (порт: {port})")
            else:
                username = default_username
                password = default_password
                port = default_port
                logging.info(f"Используются учетные данные по умолчанию для {device_ip}")

            backup_manager = MikroTikBackup(
                host=device_ip,
                username=username,
                password=password,
                port=port,
                backup_path=backup_path,
                ssh_timeout=ssh_timeout,
                command_export=command_export
            )

            if backup_manager.backup():
                successful_backups += 1
            else:
                failed_backups += 1

        except Exception as e:
            logging.error(f"Критическая ошибка при работе с {device_ip}: {str(e)}")
            failed_backups += 1

    # Итоговая статистика
    logging.info("--- Статистика выполнения ---")
    logging.info(f"Успешные бэкапы: {successful_backups}")
    logging.info(f"Неудачные бэкапы: {failed_backups}")
    logging.info(f"Всего устройств: {len(devices)}")

    if failed_backups == 0:
        logging.info("Все бэкапы выполнены успешно")
        logging.info("=== Выполнение завершено ===")
        return 0
    else:
        logging.warning(f"Имеются неудачные бэкапы: {failed_backups}")
        logging.info("=== Выполнение завершено ===")
        return 0


if __name__ == "__main__":
    try:
        exit_code = main()
        sys.exit(exit_code)
    except KeyboardInterrupt:
        logging.info("Скрипт прерван пользователем")
        sys.exit(1)
    except Exception as e:
        logging.critical(f"Непредвиденная ошибка: {str(e)}")
        sys.exit(1)
