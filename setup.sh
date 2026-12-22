#!/bin/bash
# === Скрипт установки для MikroTik-ARMA ===
set -euo pipefail

# Запуск из директории проекта
cd "$(dirname "$0")"

venv_name="env"

# =================================================
# PART0 - проверка окружения
# =================================================
echo "🔍 Проверка окружения..."

command -v python3 >/dev/null 2>&1 || {
    echo "❌ python3 не найден. Установите Python 3 (Debian: sudo apt install python3)."
    exit 1
}

# Проверка Python 3
    python3 -c 'import sys; sys.exit(0 if sys.version_info.major == 3 else 1)' || {
    echo "❌ python3 не является Python 3."
    exit 1
}

# Проверка модуля venv (ставится отдельным пакетом)
    python3 -c 'import venv' 2>/dev/null || {
    echo "❌ Модуль venv недоступен. Установите: sudo apt install python3-venv"
    exit 1
}

[ -f requirements.txt ] || {
    echo "❌ requirements.txt не найден в $(pwd)"
    exit 1
}

echo "✅ Python: $(python3 --version)"

# =================================================
# PART1 - проверка и установка зависимостей проекта
# =================================================

# Если venv присутствует, но битый (нет bin/pip) — считает отсутствующим
if [ -d "$venv_name" ] && [ ! -x "$venv_name/bin/pip" ]; then
    echo "⚠️ Виртуальное окружение '$venv_name' повреждено (нет bin/pip). Пересоздаём..."
    rm -rf "$venv_name"
fi

if [ -d "$venv_name" ]; then
    echo "⚠️ Виртуальное окружение '$venv_name' уже существует."
    read -r -p "Пересоздать? (y/N) " rebuild || rebuild=""
    if [[ "$rebuild" =~ ^[Yy]$ ]]; then
        rm -rf "$venv_name"
    else
        echo "📦 Обновляем зависимости в существующем окружении..."
        "$venv_name/bin/pip" install -U -r requirements.txt
    fi
fi

# Создаём venv, при отсутствии
if [ ! -d "$venv_name" ]; then
    echo "🛠 Создаётся виртуальное окружение '$venv_name'..."
    python3 -m venv "$venv_name"

    echo "📦 Установка зависимостей из requirements.txt..."
    "$venv_name/bin/pip" install -U pip setuptools wheel
    "$venv_name/bin/pip" install -r requirements.txt
fi

# ============================================
# PART2 - создание основных директорий проекта
# ============================================
echo "📁 Создание структуры директорий проекта..."

dirs=(
    configs/modules
    configs/modules/base
    configs/modules/additional
    configs/modules/daemon
    security
    cache
    cache/bgp_announce_routes
    cache/filter_results_dns
    cache/converter_addressLists
    cache/dns_fwd
    cache/fetch_as
    cache/main_start
    raw-data
    output-data
    configs/AddressLists
    logs/base
    logs/additional
    logs/daemon
    logs/helper
)
mkdir -p -v "${dirs[@]}"
echo "✅ Директории созданы"

# ===============================================
# PART3 - копирование конфигурации по директориям
# ===============================================
echo "♻️ Копирование шаблонных конфигураций (configs/example-configs/*) в рабочие директории (configs/, security/)..."

shopt -s nullglob

copy_example() {
    local src="$1" dst="$2"
    if [ -e "$dst" ]; then
        echo "⏭  $dst уже существует, пропуск создания"
    else
        cp -v "$src" "$dst"
    fi
}

# Base (modules)
for f in configs/example-configs/modules/base/*.yaml.example; do
    copy_example "$f" "configs/modules/base/$(basename "$f" .example)"
done

# Additional (modules)
for f in configs/example-configs/modules/additional/*.yaml.example; do
    copy_example "$f" "configs/modules/additional/$(basename "$f" .example)"
done

# Daemon (modules)
for f in configs/example-configs/modules/daemon/*.yaml.example; do
    copy_example "$f" "configs/modules/daemon/$(basename "$f" .example)"
done

# Main config
for f in configs/example-configs/config.yaml.example; do
    copy_example "$f" "configs/$(basename "$f" .example)"
done

# Security config
for f in configs/example-configs/security/*.yaml.example; do
    copy_example "$f" "security/$(basename "$f" .example)"
done

# AddressList file
for f in configs/example-configs/address_lists.yaml.example; do
    copy_example "$f" "configs/$(basename "$f" .example)"
done

echo "✅ Конфигурация скопирована"

# =================================================================
# PART4 - копирование общего скрипта-стартера для запуска конвейера
# =================================================================
echo "⚙️ Копирование run.sh ..."

for f in configs/example-configs/run.sh.example; do
    copy_example "$f" "./$(basename "$f" .example)"
done

if [ -f run.sh ]; then
    echo "⚙️ Назначение прав исполнения скрипту run.sh ..."
    chmod +x run.sh
else
    echo "⚠️ run.sh не найден, пропуск chmod"
fi

# ===========================
# PART5 - итоговая информация
# ===========================
echo ""
echo "✅ Всё готово"
echo "ℹ️  Замените шаблонную конфигурацию требуемыми данными (configs/config.yaml, configs/modules/*, security/)"
echo "📕 Более подробно Wiki проекта: https://github.com/FatNik329/MikroTik-ARMA/wiki"
echo "ℹ️ Для активации виртуального окружения ввести команду из директории проекта: source env/bin/activate"
echo "ℹ️ Запускать скрипты необходимо из корневой директории проекта (пример): python scripts/<name_group>/example.py"
echo ""
echo "🗑  Если проект неактуален, для удаления :"
echo "   1. Деактивировать виртуальное окружение, если оно активно: deactivate"
echo "   2. Удалить директорию проекта целиком: rm -rf /path/to/MikroTik-ARMA"
echo "   ℹ️  Пакеты, установленные в виртуальное окружение (env/), находятся внутри директории"
echo "      проекта и удалятся вместе с ней. Системный Python и его пакеты не затрагиваются."
