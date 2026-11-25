from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def cve_argument(value: str) -> str:
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("очікується формат CVE-РРРР-NNNN")
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів."""
    parser = argparse.ArgumentParser(prog="python -m labs.lab04.main")
    parser.add_argument("--cve", required=True, type=cve_argument)
    parser.add_argument("--input", type=Path, help="локальна відповідь NVD (JSON)")
    return parser


def load_response(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def _valid_variant(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def main(argv: list[str] | None = None) -> int:
    if not _valid_variant(VARIANT_NUMBER):
        print("Номер варіанта має бути цілим числом від 1 до 15", file=sys.stderr)
        return 2
    args = build_parser().parse_args(argv)

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except requests.exceptions.Timeout:
        return _fail("Помилка: перевищено час очікування відповіді NVD")
    except requests.exceptions.ConnectionError:
        return _fail("Помилка: не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "?"
        return _fail(f"Помилка: NVD повернув HTTP-статус {status}")
    except api_client.UnexpectedStatusError as exc:
        return _fail(f"Помилка: неочікуваний статус відповіді NVD ({exc.status_code})")
    except requests.exceptions.JSONDecodeError:
        return _fail("Помилка: відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException:
        return _fail("Помилка: не вдалося виконати запит до NVD")
    except json.JSONDecodeError:
        return _fail("Помилка: файл не містить коректного JSON")
    except UnicodeDecodeError:
        return _fail("Помилка: файл має бути у кодуванні UTF-8")
    except OSError:
        return _fail("Помилка: не вдалося прочитати файл")
    except ValueError as exc:
        return _fail(f"Помилка перевірки даних: {exc}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
