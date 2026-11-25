# Лабораторна робота №4, варіант 11

Консольна утиліта: пошук запису CVE в NVD (CVE API 2.0), правило варіанта та JSON-звіт.

- Правило варіанта 11: `baseScore >= 6.0` **і** `userInteraction == REQUIRED`
  (у тій самій вибраній оцінці CVSS v3.1).
- `userInteraction=REQUIRED`: для атаки потрібна дія користувача.

## Встановлення

```bash
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один ручний запит до NVD:

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

## Коди завершення

| Код | Значення |
|---|---|
| 0 | звіт сформовано (зокрема `not_found`, `insufficient_data`) |
| 1 | помилка мережі, HTTP, читання файлу або перевірки даних |
| 2 | неправильні аргументи або номер варіанта |

Звіт друкується в stdout (один JSON), помилки в stderr.

## Формат звіту

Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`,
`score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`, `decision`.
Стани `decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```