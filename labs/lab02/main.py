from datetime import timedelta

from labs.lab02.task1 import Admin, AuditLog, User, UserAccount
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")

    print("\nЛабораторна робота №2")
    print("Завдання 1. Система керування користувачами")
    print("=" * 60)

    audit = AuditLog()

    user = User("student15", "student15@example.com", "Cyber15!2026")

    admin = Admin(
        "admin15",
        "admin15@example.com",
        "Admin15!2026",
        ["read", "write"],
    )

    account = UserAccount(user, audit)

    print("\n1. Створення користувачів")
    print(user)
    print(admin)

    print("\n2. Перевірка автентифікації")

    result = account.login("student15", "WrongPassword", "192.168.1.15")
    print("Неправильний пароль:", result)

    result = account.login("student15", "Cyber15!2026", "192.168.1.15")
    print("Правильний пароль:", result)
    print("Сесія активна:", account.is_authenticated())
    print("IP-адреса:", account.session.ip)

    print("\n3. Перевірка електронної пошти")

    try:
        user.email = "incorrect_email"
    except ValueError as error:
        print("Помилка:", error)

    print("Поточна адреса:", user.email)

    print("\n4. Керування правами адміністратора")

    admin.grant_permission("delete")
    print("Надано право delete:", admin.has_permission("delete"))

    admin.revoke_permission("write")
    print("Право write після відкликання:", admin.has_permission("write"))

    print("Поточні права:", ", ".join(sorted(admin.permissions)))

    print("\n5. Перевірка таймауту сесії")

    account.session.last_activity -= timedelta(seconds=901)
    print("Сесія після таймауту:", account.is_authenticated())

    print("\n6. Повторний вхід та вихід")

    account.login("student15", "Cyber15!2026", "192.168.1.15")
    print("Сесія після входу:", account.is_authenticated())

    account.logout()
    print("Сесія після виходу:", account.is_authenticated())

    print("\n7. Перевірка доступу через індексацію")

    print("Користувач:", account["user"].username)
    print("Сесія:", account["session"])

    print("\n8. Деактивація користувача")

    user.deactivate()

    result = account.login("student15", "Cyber15!2026", "192.168.1.15")
    print("Вхід деактивованого користувача:", result)

    print("\n9. Журнал аудиту")
    print("-" * 60)

    audit.show_all()

    print("\nДемонстрацію завершено.")


if __name__ == "__main__":
    main()
