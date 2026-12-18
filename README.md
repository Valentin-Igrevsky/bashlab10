# Лабораторная №10 — Итоговая оценка рисков ИБ

[Отчет](report-lab10.md) · [Gist](https://gist.github.com/Valentin-Igrevsky/df1f8b2a1f32560e052fcfe1563314f5) · [Исходное задание](ASSIGNMENT.md) · [Реестр рисков CSV](evidence/risk-register.csv)

Автор: Valentin Igrevsky. Дата анализа: 18.12.2026. Основная ветка: `develop`.

Проект: MVP отзывов и бронирования кафе и ресторанов на WordPress. Подготовлены анализ ПДн и OTP, выбор AppSec-инструментов, четыре CVE ядра за последний год, аналитическая записка 7.1–7.8, 17 рисков со стратегиями и целевыми остаточными оценками. Исследована официальная справка Tripadvisor; прямые формы не отобразились в текущем браузере, ограничение зафиксировано.

Это проектная оценка. Контроли и Security Gates описывают требования к будущему сервису; прохождение сканеров на этом MVP не заявляется. Практически выполнены три локальных учебных PoC SQLi/SSTI/IDOR и проверены их исправления.

## Стек

| Направление | Инструменты |
|---|---|
| SAST и IaC | Semgrep, Checkov, Bandit для Python, Horusec |
| SCA / OSA | cdxgen → CycloneDX SBOM → Dependency-Track; отдельная инвентаризация CMS, тем и плагинов |
| Контейнеры | Trivy по digest финального образа |
| Поиск секретов, часть задач DLP | Gitleaks, TruffleHog |
| DAST | OWASP ZAP, sqlmap, Wapiti; Katana для сбора маршрутов |

OSA здесь предварительно означает Open Source Analysis. Bandit не проверяет PHP, Katana не заменяет сканер уязвимостей, а поиск секретов не покрывает всю DLP. Подробные границы и gates приведены в отчете.

## Воспроизведение

Из каталога `lab10`, Python 3 и Jinja2 (в выполненном прогоне 3.1.6):

```bash
python3 poc/demonstrate.py
python3 scripts/build_risk_register.py
python3 scripts/summarize_sources.py
python3 scripts/verify_artifacts.py
```

Если Jinja2 отсутствует, используйте отдельное окружение:

```bash
python3 -m venv .venv
.venv/bin/pip install -r poc/requirements.txt
.venv/bin/python poc/demonstrate.py
```

PoC работает в памяти, не открывает сетевой порт и использует вымышленные записи. Проверяются чужая запись, обычная разрешенная операция, SQL payload и интерпретация шаблонного выражения до/после исправления. Результат — `evidence/poc-results.json`.

`scripts/build_risk_register.py` содержит исходные экспертные оценки и обновляет CSV/JSON, отдельную матрицу и матрицу в отчете. Скрипт не измеряет вероятность атаки. Остаточные баллы — цели, которые требуют приемки мер.

`scripts/summarize_sources.py` читает уже сохраненные CVE, каталог KEV и браузерные наблюдения; создает сводку и SHA256. Он не обновляет данные из интернета. Исторический снимок не заменяет повторную проверку перед фактическим выпуском.

Для повторения наблюдений нужны Selenium, Chromium и совместимый ChromeDriver по путям `/usr/bin/chromium` и `/usr/bin/chromedriver`:

```bash
python3 scripts/observe_reference.py
python3 scripts/observe_reference.py \
  https://www.tripadvisorsupport.com/en-US/hc/traveler/articles/498 \
  https://www.tripadvisorsupport.com/en-US/hc/traveler/articles/520
```

Скрипт читает публичные страницы без отправки форм. Результат зависит от доступности сайта и отображения JavaScript; наблюдения содержат время, URL, поля, текст и снимок экрана. После обновления наблюдений повторите сводку источников.

## Артефакты

- `report-lab10.md` — полный отчет в формате лабораторных 8–9.
- `evidence/risk-register.{csv,json}` — 17 рисков: вектор, последствия, стратегия, владелец, мера и критерий приемки.
- `evidence/cve-summary.json` — четыре CVE WordPress Core, CVSS, даты и KEV.
- `evidence/sources/` и `evidence/sources.json` — первичные снимки и контрольные суммы.
- `evidence/reference/` — наблюдения Tripadvisor, включая недоступные формы и доступную справку.
- `poc/demonstrate.py`, `evidence/poc-results.json` — три учебных CWE с проверкой исправлений.
- `evidence/verification.json` — проверка целостности артефактов.
- `evidence/repository.json`, `evidence/gist.json` — сведения о публикации.

Проектная версия CMS — WordPress 7.2 по официальной странице загрузки на дату анализа. Выбранные четыре CVE не затрагивают эту версию по указанным диапазонам; это не является заключением об отсутствии других уязвимостей.
