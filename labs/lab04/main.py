import argparse
import json
import re
import sys
from pathlib import Path

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER


def load_response(path: str | Path) -> object:
    """Читає локальну відповідь NVD з JSON-файла."""
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def main(argv: list[str] | None = None) -> int:
    """Запускає аналіз CVE та формує JSON-звіт."""
    parser = argparse.ArgumentParser(description="NVD vulnerability analyzer")
    parser.add_argument("--cve", required=True)
    parser.add_argument("--input", type=Path)
    args = parser.parse_args(argv)

    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", args.cve):
        parser.error("Некоректний формат CVE")

    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not 1 <= VARIANT_NUMBER <= 15
    ):
        print("Некоректний номер варіанта", file=sys.stderr)
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)

        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)

    except api_client.ApiClientError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    except OSError:
        print("Помилка читання файла", file=sys.stderr)
        return 1

    except (json.JSONDecodeError, UnicodeError):
        print("Некоректний JSON-файл", file=sys.stderr)
        return 1

    except ValueError as exc:
        print(f"Помилка даних: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
