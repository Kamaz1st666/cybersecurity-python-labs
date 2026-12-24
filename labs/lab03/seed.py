import json
import logging
import math
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

logger = logging.getLogger(__name__)

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


def validate_data(data):
    categories = data["categories"]
    records = data["records"]

    if len(categories) != 3 or len(records) != 8:
        raise ValueError("Очікується 3 категорії та 8 записів")

    category_ids = {category["id"] for category in categories}

    if category_ids != {1, 2, 3}:
        raise ValueError("Некоректні ідентифікатори категорій")

    for record in records:
        value = record["value"]

        if type(value) not in (int, float):
            raise ValueError("Некоректний тип оцінки ризику")

        if not math.isfinite(value) or not 0 <= value <= 10:
            raise ValueError("Оцінка ризику має бути від 0 до 10")

        if record["category_id"] not in category_ids:
            raise ValueError("Категорія не існує")

        if record["status"] not in {"new", "in_progress", "done"}:
            raise ValueError("Некоректний статус")


def seed_database():
    initialize_database()

    try:
        with closing(get_connection()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")

            categories_count = connection.execute(
                "SELECT COUNT(*) FROM categories"
            ).fetchone()[0]

            records_count = connection.execute(
                "SELECT COUNT(*) FROM records"
            ).fetchone()[0]

            if categories_count or records_count:
                print("База вже заповнена. Дані не змінено.")
                return

            data = json.loads(SEED_PATH.read_text(encoding="utf-8"))
            validate_data(data)

            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (:id, :name)",
                data["categories"],
            )

            connection.executemany(
                """
                    INSERT INTO records
                        (code, title, category_id, value, status)
                    VALUES
                        (:code, :title, :category_id, :value, :status)
                    """,
                data["records"],
            )

        print("Базу даних успішно заповнено.")
        print("Категорій: 3")
        print("Записів: 8")

    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        logger.error("Помилка заповнення бази: %s", error)
        raise SystemExit(1) from error


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    seed_database()
