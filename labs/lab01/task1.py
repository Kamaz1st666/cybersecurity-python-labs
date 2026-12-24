import random
import string
from collections import Counter

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

passwords = [
    "IoT@S3curity",
    "standard",
    "Blockchain@Pr0tect",
    "typical123",
    "AI@Cybersec",
    "normal",
    "Quantum@Crypt0",
    "general123",
    "Edge@S3curity",
    "common",
]

criteria = {
    "min_length": 8,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

forbidden_passwords = {
    "standard",
    "typical123",
    "normal",
    "general123",
    "common",
    "guest",
}


def analyze_password(password, counts):
    min_length = criteria["min_length"]

    if password in forbidden_passwords or len(password) < min_length:
        return "Заборонений"

    checks = [
        any(c.isdigit() for c in password),
        any(c.isupper() for c in password),
        any(c in string.punctuation for c in password),
    ]

    score = sum(checks)

    if score == 3:
        if len(password) >= min_length + 4 and counts[password] == 1:
            return "Дуже сильний"
        return "Сильний"

    if score == 2:
        return "Середній"

    return "Слабкий"


def main():
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("\nЗавдання 1. Аналізатор паролів\n")

    all_passwords = passwords.copy()
    indices = random.sample(range(len(passwords)), 3)

    for index in indices:
        all_passwords.append(passwords[index])

    counts = Counter(all_passwords)

    print(f"{'Пароль':<25} {'Довжина':<10} {'Надійність':<18} Повторів")
    print("-" * 70)

    for password in all_passwords:
        strength = analyze_password(password, counts)
        print(f"{password:<25} {len(password):<10} {strength:<18} {counts[password]}")


if __name__ == "__main__":
    main()
