import argparse
import json
import logging
import re
from collections import Counter
from pathlib import Path

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logger = logging.getLogger(__name__)

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"(?P<host>\S+)\s+sudo:\s+"
    r"(?P<user>\S+)\s*:\s*"
    r"TTY=(?P<tty>[^;]+);\s*"
    r"PWD=(?P<pwd>[^;]+);\s*"
    r"USER=(?P<target_user>[^;]+);\s*"
    r"COMMAND=(?P<command>.+)$"
)


def load_alert_commands(value):
    path = Path(value)

    if path.is_file():
        commands = path.read_text(encoding="utf-8").splitlines()
    else:
        commands = value.split(",")

    return [command.strip() for command in commands if command.strip()]


def parse_log(path):
    entries = []
    invalid_lines = 0

    with path.open(encoding="utf-8") as file:
        for number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            match = LOG_PATTERN.fullmatch(line.strip())

            if match is None:
                invalid_lines += 1
                logger.warning("Некоректний рядок №%s", number)
                continue

            entry = {key: value.strip() for key, value in match.groupdict().items()}

            entries.append(entry)

    return entries, invalid_lines


def find_alerts(command, alert_commands):
    matches = []

    for alert in alert_commands:
        pattern = re.escape(alert)

        if alert == "chmod 777":
            pattern = r"chmod\s+(?:-\S+\s+)*777"

        pattern = r"(?<![\w.-])" + pattern + r"(?![\w.-])"

        if re.search(pattern, command):
            matches.append(alert)

    return matches


def analyze(entries, alert_commands):
    user_counts = Counter()
    suspicious_counts = Counter()
    suspicious_entries = []
    root_executions = 0

    for entry in entries:
        username = entry["user"]
        command = entry["command"]

        user_counts[username] += 1

        if entry["target_user"] == "root":
            root_executions += 1

        matches = find_alerts(command, alert_commands)

        if matches:
            suspicious_counts[username] += 1

            suspicious_entries.append(
                {
                    **entry,
                    "matched_alerts": matches,
                }
            )

            logger.warning(
                "Підозріла команда: %s | %s",
                username,
                command,
            )

    return {
        "total_commands": len(entries),
        "root_executions": root_executions,
        "suspicious_commands": len(suspicious_entries),
        "commands_by_user": dict(user_counts.most_common()),
        "suspicious_by_user": dict(suspicious_counts.most_common()),
        "alerts": suspicious_entries,
    }


def show_report(report):
    print("\n=== Результати аудиту Sudo ===")
    print("Усього команд:", report["total_commands"])
    print("Команд від імені root:", report["root_executions"])
    print("Підозрілих команд:", report["suspicious_commands"])
    print("Некоректних рядків:", report["invalid_lines"])

    print("\n=== Підозрілі операції ===")

    for entry in report["alerts"]:
        print(f"[ALERT] {entry['user']} | {entry['command']} | TTY={entry['tty']}")

    print("\n=== Статистика користувачів ===")

    for username, count in report["commands_by_user"].items():
        suspicious = report["suspicious_by_user"].get(username, 0)

        print(f"{username}: команд — {count}, підозрілих — {suspicious}")


def main():
    parser = argparse.ArgumentParser(description="Аудитор привілейованих команд Sudo")

    parser.add_argument("--sudo-log", required=True, type=Path)
    parser.add_argument("--alert-commands", required=True)
    parser.add_argument("--out-json", required=True, type=Path)

    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="[%(levelname)s] %(message)s",
    )

    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("\nЗавдання 2. Аудитор привілейованих команд")

    try:
        alert_commands = load_alert_commands(args.alert_commands)

        if not alert_commands:
            raise ValueError("Список небезпечних команд порожній")

        logger.info("Читання журналу: %s", args.sudo_log)

        entries, invalid_lines = parse_log(args.sudo_log)

        report = analyze(entries, alert_commands)
        report["invalid_lines"] = invalid_lines

        show_report(report)

        args.out_json.parent.mkdir(parents=True, exist_ok=True)

        args.out_json.write_text(
            json.dumps(report, ensure_ascii=False, indent=4),
            encoding="utf-8",
        )

        logger.info("JSON-звіт збережено: %s", args.out_json)

    except (OSError, ValueError) as error:
        logger.error("%s", error)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
