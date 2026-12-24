from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

users = {
    "quantum_researcher": {
        "role": "quantum_security",
        "clearance": 4,
        "department": "Quantum Research",
        "active": True,
    },
    "post_quantum_dev": {
        "role": "pq_cryptographer",
        "clearance": 4,
        "department": "Post-Quantum",
        "active": True,
    },
    "network_security": {
        "role": "network_security",
        "clearance": 3,
        "department": "Network Security",
        "active": True,
    },
    "crypto_intern": {
        "role": "crypto_intern",
        "clearance": 1,
        "department": "Internship",
        "active": True,
    },
    "quantum_sim": {
        "role": "simulator",
        "clearance": 2,
        "department": "Simulation",
        "active": False,
    },
}

resources = [
    ("quantum_algorithms", 4),
    ("pq_implementations", 4),
    ("network_protocols", 3),
    ("learning_materials", 1),
    ("quantum_keys", 4),
    ("educational_content", 1),
    ("hybrid_systems", 3),
    ("quantum_computers", 4),
    ("crypto_libraries", 2),
    ("tutorials", 1),
]

security_levels = (
    "Educational",
    "Research",
    "Classified Research",
    "Quantum Secure",
)

blocked_users = {
    "quantum_sim",
    "quantum_attack",
    "algorithm_theft",
}


def check_access(username, level):
    if username not in users:
        return "DENY (User not found)"

    if username in blocked_users:
        return "DENY (User is blocked)"

    if not users[username]["active"]:
        return "DENY (Account inactive)"

    if users[username]["clearance"] >= level:
        return "ALLOW"

    return "DENY (Insufficient clearance)"


def main():
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")

    print("\nЗавдання 2. Система контролю доступу")
    print("\nРесурси системи:")
    print("-" * 65)

    for resource, level in resources:
        print(f"{resource:<25} {security_levels[level - 1]}")

    print("\nРезультати перевірки доступу:")
    print("-" * 65)

    allowed = 0
    denied = 0

    for username in users:
        for resource, level in resources:
            result = check_access(username, level)

            print(f"user={username} resource={resource} -> {result}")

            if result == "ALLOW":
                allowed += 1
            else:
                denied += 1

    print("\nСтатистика:")
    print(f"Усього перевірок: {allowed + denied}")
    print(f"Дозволено: {allowed}")
    print(f"Відмовлено: {denied}")


if __name__ == "__main__":
    main()
