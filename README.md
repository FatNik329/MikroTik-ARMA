<div align="center"> 

# MikroTik-ARMA

[![License](https://img.shields.io/github/license/FatNik329/MikroTik-ARMA)](https://github.com/FatNik329/MikroTik-ARMA/blob/master/LICENSE)
[![Release](https://img.shields.io/github/v/release/FatNik329/MikroTik-ARMA?color=brown)](https://github.com/FatNik329/MikroTik-ARMA/releases)
[![Wiki badge](https://img.shields.io/badge/wiki-page-darkblue)](https://github.com/FatNik329/MikroTik-ARMA/wiki)
[![Language](https://img.shields.io/badge/Python-v3.11-green)](https://www.python.org/downloads)
[![RouterOS](https://img.shields.io/badge/RouterOS-6.49-blue)](https://help.mikrotik.com/docs/display/ROS/RouterOS)
[![DNScrypt-proxy](https://img.shields.io/badge/DNScrypt--proxy-page-silver)](https://github.com/DNSCrypt/dnscrypt-proxy)
[![RouterAPI](https://img.shields.io/badge/RouterOS--api-page-turquoise)](https://pypi.org/project/RouterOS-api)
[![RIPEstat](https://img.shields.io/badge/RIPEstat-page-darkblue)](https://stat.ripe.net)
[![bgp.tools](https://img.shields.io/badge/bgp.tools-page-darkred)](https://bgp.tools)
[![IPLocate](https://img.shields.io/badge/IPLocate-page-000022)](https://www.iplocate.io)
[![IPinfo](https://img.shields.io/badge/IPinfo-page-00b7e1)](https://ipinfo.io)
[![IANA](https://img.shields.io/badge/IANA-page-56b622)](https://www.iana.org)
[![ExaBGP](https://img.shields.io/badge/ExaBGP-page-7e7b54)](https://github.com/Exa-Networks/exabgp)
![AI](https://img.shields.io/badge/AI-page-5661fb)
![Russia](https://img.shields.io/badge/ru-Russia-white)

<img src="images/arma-preview.jpg" alt="MikroTik-ARMA" style="width: 90%; max-width: 960px; max-height: 480px; aspect-ratio: 16/9; object-fit: contain;"/>

</div>

-----

## Что это такое

**Automated Router Mikrotik AddressList (ARMA)** - система автоматизации для **MikroTik**: она собирает данные о доменах, IP-адресах, автономных системах и сетевых соединениях, обрабатывает их и формирует готовые **Address Lists**. Результат можно применить на Master-устройстве и синхронизировать с подчинёнными устройствами.

Проект написан на **Python**, работает на **Linux** и управляется YAML-конфигурацией. Основные задачи - избавить администратора от ручного сбора адресов и поддержания списков в актуальном состоянии, сохранив прозрачность данных и контроль над сетевыми политиками.

> [!IMPORTANT]
> MikroTik-ARMA управляет адресными списками и, в поддерживаемых сценариях, DNS Forward-записями. Она **не создаёт правила firewall, mangle, NAT или маршрутизации автоматически**. Полученные списки используются в ваших собственных правилах MikroTik.

## Зачем это нужно

Поддержание актуальных списков для фильтрации и приоритизации трафика обычно требует ручного сбора IP и доменов из разных источников, распространения обновлений на устройства и постоянного контроля актуальности. ARMA берёт эту рутину на себя и даёт:

- **Независимость от чужих списков** - вы сами задаёте критерии (шаблоны доменов, ASN), а система отбирает адреса на основе реальной сетевой активности.
- **Прозрачность** - видно, на основании каких данных построены правила (YAML/JSON-отчёты), их можно проверить и скорректировать.
- **Единую точку истины** - данные для фильтрации и приоритизации управляются из централизованной конфигурации, а не разбросаны по устройствам.
- **Сквозную автоматизацию** - сбор данных → обогащение ASN → генерация конфигов → синхронизация с устройствами.

Практические сценарии:

- **Фильтрация и безопасность** - блокировка рекламы, вредоносных IP, нежелательного контента, автоматическое пополнение списков угроз.
- **Оптимизация трафика** - приоритизация или отделение трафика к сервисам (YouTube, VoIP, CDN), гео-маршрутизация по принадлежности IP к странам.
- **Анализ и мониторинг** - карта сетевой активности на основе DNS-запросов и активных соединений, аудит используемых ресурсов.
- **Администрирование** - централизованное управление списками на одном или нескольких устройствах, автоматизация рутины, резервное копирование конфигураций.

## Возможности

> [!NOTE]
> Деление на «основной конвейер» и «дополнительные модули» - историческое: так группы `scripts/base/` и `scripts/additional/` сложились в процессе разработки. Оно не отражает важность или обязательность модулей - часть «дополнительных» используется не реже базовых. Набор запускаемых модулей определяется вашими задачами.

### Основной конвейер

- **DNS-анализ (`dns_fwd`)** - сбор запросов из LTSV-журнала dnscrypt-proxy, его Monitoring API или JSONL-логов коллектора, шаблоны доменов, включая wildcard (`*.example.com`) и IDN (`пример.рф`, `.бел`), DNS-резолвинг, кэширование, история и структурированные YAML-результаты.
- **Получение ASN-префиксов (`fetch_as_prefixes`)** - IPv4/IPv6-префиксы для заданных автономных систем из RIPE Stat и данных bgp.tools, кэширование и резервные копии.
- **Генерация конфигураций (`converter_addressLists`)** - преобразование собранных DNS/ASN-данных в `.rsc`-файлы для доменов, IP-адресов и ASN-префиксов, поддерживаются IPv4/IPv6, Public Suffix List и DNS Forwarders.
- **Синхронизация (`sync_master`, `sync_slave`)** - применение списков к Master-устройствам по API и передача выбранных списков на Slave-устройства. Режимы: домены, IP-адреса, ASN и комбинированные варианты, поддерживаются пользовательские `.rsc` из каталога `Custom`. Для DNS Forward-записей RouterOS 7.x предусмотрен отдельный режим `dns-fwd`, задаваемый для конкретного устройства.
- **Оркестратор (`main_start`)** - последовательный запуск выбранных модулей, кэширование интервалов, пауза после ошибок, общий таймаут, защита от параллельного запуска, мониторинг логов, уведомления в Telegram/Email и push-heartbeat.

### Дополнительные модули

- **Сбор DNS-логов** - `dns_logs_collector` читает named pipes и имеет плагины для dnscrypt-proxy и dnsmasq, записывая события в JSONL с ротацией и очисткой.
- **Динамический BGP-анонсер** - `bgp_announce_routes` работает с ExaBGP: анонсирует и отзывает маршруты по изменениям в TXT-списках и поддерживает BGP-атрибуты.
- **Резервное копирование MikroTik** - `backup_Mikrotik` сохраняет экспортированную по SSH конфигурацию в RSC-файлы на сервере управления.
- **Анализ сети и IP-адресов** - `get_IP_Connections`, `ip_analyst`, `ip_comparator`, `enrich_catsort_domains`, `filter_results_dns`: сбор IP из активных соединений, классификация по ASN/стране, сравнение наборов, фильтрация и обогащение доменных данных.
- **Справочные данные и преобразования** - `get_asn_mmdb`, `get_asn_prefixes`, `get_suffixList`, `tld_parser`, `json_to_txt`, `yaml_to_txt`, `gen_filter_forwarding`.
- **Обслуживание и диагностика** - `logs_rotate`, `actions_ARMA_List`, `clean_results_dns`, `check_configs`, `mmdb-check`.
- **Проверяемое обновление** - `update_project` строит план по `project-manifest.yaml`, скачивает релиз с проверкой SHA-256, создаёт резервную копию управляемых файлов и умеет выполнять откат.

Модули не обязательно запускать все сразу: нужные обработчики включаются в `main_start.launch_chain` в `configs/config.yaml`. Длительно работающие сервисы (`dns_logs_collector` и BGP-анонсер) оформляются отдельными службами systemd. Оркестратор можно расширять собственными скриптами через `scripts_discovery`, при необходимости новые модули и динамические ключи описываются в `project-manifest.yaml`.

## Как устроен проект

```text
DNS-журналы / API / JSONL ─┐
ASN и префиксы ────────────┼─► raw-data ─► output-data/*.rsc ─► sync_master ─► sync_slave
дополнительные источники ──┘                  ▲
                                     converter_addressLists
```

Основные каталоги:

- `scripts/main_start.py` - оркестратор;
- `scripts/base/` - модули сбора DNS, ASN, конвертации и синхронизации;
- `scripts/additional/` - утилиты, шаблонные клиенты и вспомогательные модули;
- `scripts/daemon/` - фоновые сервисы DNS-логов и BGP-анонсера;
- `scripts/maintenance/` и `scripts/helper/` - обслуживание и инструменты администратора;
- `core/` - общая логика, менеджер конфигурации и плагины DNS-логов;
- `configs/` - рабочие настройки и исходные шаблоны; `security/` - секреты и параметры подключений;
- `raw-data/`, `output-data/`, `cache/`, `logs/` - данные, результаты, кэш и журналы работы.


### Конфигурация

Настройки разделены на три уровня:

- **`configs/config.yaml`** - параметры оркестратора и ротации логов;
- **`configs/modules/{base,additional,daemon}/<модуль>.yaml`** - параметры конкретных модулей. При наличии модульного файла его значения имеют приоритет над секцией в `configs/config.yaml` (вложенные словари объединяются, списки и скаляры заменяются);
- **`security/`** - `mikrotik.yaml` с устройствами и параметрами синхронизации и `notify.yaml` с настройками Telegram, Email и push-мониторинга.

Исходные данные списков находятся в `configs/AddressLists/<имя_списка>/`: DNS-шаблоны - в `DNS/*.yaml`, номера AS - в `AS/as_list.json5`. Перечень обрабатываемых списков задаётся в `configs/address_lists.yaml`.

Примеры конфигурации лежат в `configs/example-configs/`, при установке `setup.sh` копирует их в рабочие каталоги, **не перезаписывая существующие файлы**. Значения в примерах демонстрационные: перед первым запуском их нужно заменить. Для семейств `ip_analyst`, `filter_results_dns`, `json_to_txt` и `yaml_to_txt` сначала создаётся рабочий скрипт из файла `*.example`, а параметры его экземпляра задаются в соответствующем модульном YAML.

## Требования и совместимость

- **ОС:** Linux с Bash, для обновлятора `update_project.py` - только Linux.
- **Python:** 3.10 или новее (ориентир - 3.11+), модуль `venv`. Зависимости перечислены в `requirements.txt`.
- **MikroTik:** для синхронизации и части утилит нужны сервисы API/API-SSL, для `backup_Mikrotik` и `lm_sensors` - SSH. API-синхронизация списков рассчитана на RouterOS 6/7, режим `dns-fwd` - только на RouterOS 7.x.
- **DNS-данные:** используются LTSV-журнал dnscrypt-proxy, его Monitoring API либо JSONL от коллектора. Для `dns_logs_collector` нужны named pipes соответствующего DNS-сервиса и один из поддерживаемых плагинов (`dnscrypt-proxy`, `dnsmasq`).
- **BGP-анонсер:** ExaBGP устанавливается из `requirements.txt`, для работы нужен заполненный `configs/exabgp.conf` и настроенный BGP-сосед.
- Для обращения к внешним реестрам, DNS-серверам, Telegram, SMTP и push-мониторингу требуется сетевой доступ.

Проверку и тестовый запуск рекомендуется проводить на отдельном стенде или тестовом MikroTik, не направляя первые запуски сразу на продуктивные устройства.

## Установка

> [!IMPORTANT]
> По задумке автора, планируется, что пользователь будет использовать ТОЛЬКО релизные версии проекта из [Release](https://github.com/FatNik329/MikroTik-ARMA/releases). Промежуточные изменения, ещё не зафиксированные в конечном релизе, могут сломать используемую в текущий момент реализацию.

Для клонирования проекта:

```bash
git clone https://github.com/FatNik329/MikroTik-ARMA.git
cd MikroTik-ARMA
```

Для скачивания конкретного релиза (замените `<VERSION>` на нужный тег):

```bash
wget https://github.com/FatNik329/MikroTik-ARMA/archive/refs/tags/<VERSION>.tar.gz
tar -xvf <VERSION>.tar.gz
cd MikroTik-ARMA
```

Все команды скриптов далее выполняются **из корня MikroTik-ARMA**.

```bash
bash setup.sh
source env/bin/activate
```

`setup.sh` создаёт виртуальное окружение `env/`, устанавливает зависимости, создаёт каталоги, копирует недостающие примеры конфигурации и `run.sh`. Затем заполните рабочие YAML и `security/`, создайте или добавьте список:

```bash
python scripts/helper/actions_ARMA_List.py --create-list ExampleList
```

Команда создаёт структуру для листа и добавляет его в `configs/address_lists.yaml`, демонстрационные домены и ASN в созданных файлах нужно заменить реальными данными. После настройки проверьте конфигурацию и состав обнаруживаемых скриптов:

```bash
python scripts/helper/check_configs.py --verbose
python scripts/main_start.py --check-scripts
```

## Запуск

Для единоразового ручного запуска всего разрешённого конвейера:

```bash
python scripts/main_start.py
```

Какие группы и модули запускать, задаётся в `configs/config.yaml` (`main_start.launch_chain`, `scripts_discovery`, `execution_order`), а интервалы и повтор после ошибки - в `settings_cache`. Оркестратор сам проверяет кэш и не допускает одновременного выполнения двух конвейеров.

Для регулярной работы используйте созданный `run.sh` через cron или systemd timer, пример записи cron есть в `configs/example-configs/run.sh.example`.

Отдельные модули можно запускать вручную из корня проекта, например:

```bash
python scripts/base/dns_fwd.py
python scripts/base/fetch_as_prefixes.py
python scripts/base/converter_addressLists.py
python scripts/base/sync_master.py --dry-run
```

Перед реальной синхронизацией проверьте план через `--dry-run` и убедитесь, что в `security/mikrotik.yaml` указаны корректные устройства и права. Первый запуск конкретного модуля удобнее выполнять отдельно, чтобы проверить входные данные, журнал и результат до включения всей цепочки.

## Обслуживание и обновление

- `python scripts/main_start.py --check-scripts` показывает обнаруженные скрипты, последние/ожидаемые запуски и ошибки.
- `python scripts/helper/check_configs.py --verbose` сверяет рабочие YAML с эталонными шаблонами, но не проверяет корректность значений.
- Логи находятся в `logs/`, ротацию выполняет `scripts/maintenance/logs_rotate.py`.
- Для диагностики MMDB-файла используйте `python scripts/helper/mmdb-check.py <путь-к-файлу.mmdb>`.

Перед обновлением остановите расписание и службы, сделайте полную резервную копию и сохраните собственные шаблонные клиенты отдельно. Затем:

```bash
python scripts/helper/update_project.py --plan
python scripts/helper/update_project.py --apply
```

Обновлятор не заменяет установку зависимостей и не переносит параметры конфигурации, после него установите зависимости, выполните `check_configs.py --verbose` и проведите тестовый запуск. Подробности - в Wiki.

## Ограничения

Точность результата зависит от DNS-серверов, MMDB-баз, выбранных шаблонов и ASN, а также от качества внешних источников. Система помогает собрать и поддерживать списки, но не гарантирует полноту сетевых данных и не принимает за администратора решения о политике фильтрации.

Именно поэтому **MikroTik-ARMA** следует рассматривать как **координатора, а не абсолютного арбитра**: он предоставляет наилучшие из возможных данных на основе заданных критериев, беря на себя сбор, анализ и синхронизацию, но оставляет конечный контроль над сетевыми политиками администратору.

## Документация

Полное описание архитектуры, каждого модуля, форматов данных и параметров конфигурации находится в **[Wiki проекта](https://github.com/FatNik329/MikroTik-ARMA/wiki)**. Рекомендуемый порядок чтения: «Установка и требования» → «Архитектура системы» → «Основная конфигурация» → «Запуск и использование (основы)».

## Лицензия

Проект распространяется под лицензией **GPLv3**.

## О проекте

**MikroTik-ARMA** создавался «не программистом» в содружестве с ИИ, но с упором на практичность и эффективность. Это pet-проект, который вырос в полноценный инструмент, потому что решаемая им проблема универсальна. Если вам близка философия автоматизации «для себя» и вы готовы мириться с некоторым своеобразием подхода - welcome to the club! 🤝
