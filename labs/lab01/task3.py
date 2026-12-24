import csv
import hashlib
import hmac
import json
from datetime import datetime
from functools import wraps
from pathlib import Path

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

MIN_LENGTH = 9
SALT = f"{VARIANT_NUMBER:05d}"

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

users_db = []

users_to_register = (
    ("user01", "Quantum@123"),
    ("user02", "Security@456"),
    ("user03", "Network@789"),
    ("user04", "Crypto@2026"),
    ("user05", "Blockchain@15"),
    ("user06", "Research@123"),
    ("user07", "Protection@456"),
    ("user08", "CyberSafe@789"),
    ("user09", "SecureData@15"),
    ("user10", "QuantumKey@99"),
)


class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:
    if not password or not salt:
        raise ValueError("Пароль або сіль порожні")

    if len(password) < MIN_LENGTH:
        raise ValidationError("Пароль занадто короткий")

    return hashlib.sha1((password + salt).encode("utf-8")).hexdigest()


def create_user(username, password):
    if not username:
        raise ValueError("Порожній логін")

    return username, generate_hash(password, SALT)


def create_users(users_list):
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    with USERS_FILE.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)

        for username, password in users_list:
            writer.writerow(create_user(username, password))


def read_users():
    with USERS_FILE.open("r", encoding="utf-8", newline="") as file:
        return list(csv.reader(file))


def log_event(func):
    @wraps(func)
    def wrapper(username, password):
        result = False

        try:
            result = func(username, password)
            return result

        finally:
            event = {
                "event": "login",
                "user": username,
                "result": "success" if result else "failure",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": [],
                "kwargs": {},
            }

            DATA_DIR.mkdir(parents=True, exist_ok=True)

            if LOG_FILE.exists():
                with LOG_FILE.open("r", encoding="utf-8") as file:
                    logs = json.load(file)
            else:
                logs = []

            logs.append(event)

            with LOG_FILE.open("w", encoding="utf-8") as file:
                json.dump(logs, file, indent=4, ensure_ascii=False)

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    if not username or not password:
        raise ValueError("Логін або пароль порожні")

    password_hash = generate_hash(password, SALT)

    for saved_username, saved_hash in users_db:
        if saved_username == username:
            return hmac.compare_digest(saved_hash, password_hash)

    return False


def main():
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")

    print("\nЗавдання 3. Хешування та автентифікація")
    print("Алгоритм: SHA-1")
    print(f"Персональна сіль: {SALT}")
    print(f"Мінімальна довжина пароля: {MIN_LENGTH}")

    try:
        create_users(users_to_register)
        users_db[:] = read_users()

        print("\nБаза користувачів:")
        print("-" * 65)
        print(f"{'Логін':<15} Хеш пароля")

        for username, password_hash in users_db:
            print(f"{username:<15} {password_hash}")

        print(f"\nЗареєстровано користувачів: {len(users_db)}")

        print("\nПеревірка автентифікації:")

        tests = (
            ("user01", "Quantum@123"),
            ("user02", "WrongPassword"),
            ("unknown", "UnknownPass123"),
            ("user03", "Network@789"),
            ("user04", "123"),
            ("user05", ""),
        )

        for username, password in tests:
            try:
                result = login(username, password)
                status = "SUCCESS" if result else "FAILURE"
                print(f"{username}: {status}")

            except (ValidationError, ValueError) as error:
                print(f"{username}: ERROR ({error})")

        print("\nФайли успішно створено:")
        print("data/users.csv")
        print("data/log.json")

    except FileNotFoundError as error:
        print(f"Файл не знайдено: {error}")

    except PermissionError as error:
        print(f"Помилка доступу: {error}")

    except OSError as error:
        print(f"Помилка роботи з файлом: {error}")

    except ValidationError as error:
        print(f"Помилка валідації: {error}")

    except ValueError as error:
        print(f"Помилка значення: {error}")


if __name__ == "__main__":
    main()
