from contextlib import closing

from labs.lab03.database import get_connection
from labs.lab03.schemas import CategoryCreate, RecordCreate, RecordReplace

RECORD_SELECT = """
    SELECT records.id, records.code, records.title,
           records.category_id, records.value, records.status,
           categories.name AS category_name
    FROM records
    JOIN categories ON records.category_id = categories.id
"""


def get_categories():
    with closing(get_connection()) as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()

    return [{"id": row[0], "name": row[1]} for row in rows]


def create_category(data: CategoryCreate):
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "INSERT INTO categories (name) VALUES (?)",
            (data.name,),
        )
        return {"id": cursor.lastrowid, "name": data.name}


def delete_category(category_id: int):
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "DELETE FROM categories WHERE id = ?",
            (category_id,),
        )
        return cursor.rowcount > 0


def record_to_dict(row):
    return {
        "id": row[0],
        "code": row[1],
        "title": row[2],
        "category_id": row[3],
        "value": row[4],
        "status": row[5],
        "category_name": row[6],
    }


def get_records(
    category_id=None,
    status=None,
    min_value=None,
    q=None,
    limit=20,
    offset=0,
):
    query = (
        RECORD_SELECT
        + """
        WHERE (? IS NULL OR records.category_id = ?)
          AND (? IS NULL OR records.status = ?)
          AND (? IS NULL OR records.value >= ?)
          AND (? IS NULL OR instr(records.title, ?) > 0)
        ORDER BY records.id
        LIMIT ? OFFSET ?
        """
    )

    with closing(get_connection()) as connection:
        rows = connection.execute(
            query,
            (
                category_id,
                category_id,
                status,
                status,
                min_value,
                min_value,
                q,
                q,
                limit,
                offset,
            ),
        ).fetchall()

    return [record_to_dict(row) for row in rows]


def get_record(record_id: int):
    with closing(get_connection()) as connection:
        row = connection.execute(
            RECORD_SELECT + " WHERE records.id = ?",
            (record_id,),
        ).fetchone()

    return record_to_dict(row) if row else None


def insert_record(connection, data: RecordCreate):
    cursor = connection.execute(
        """
        INSERT INTO records
            (code, title, category_id, value, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            data.code,
            data.title,
            data.category_id,
            data.value,
            data.status,
        ),
    )

    row = connection.execute(
        RECORD_SELECT + " WHERE records.id = ?",
        (cursor.lastrowid,),
    ).fetchone()

    return record_to_dict(row)


def create_record(data: RecordCreate):
    with closing(get_connection()) as connection, connection:
        return insert_record(connection, data)


def replace_record(record_id: int, data: RecordReplace):
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            """
            UPDATE records
            SET code = ?, title = ?, category_id = ?,
                value = ?, status = ?
            WHERE id = ?
            """,
            (
                data.code,
                data.title,
                data.category_id,
                data.value,
                data.status,
                record_id,
            ),
        )

        if cursor.rowcount == 0:
            return None

        row = connection.execute(
            RECORD_SELECT + " WHERE records.id = ?",
            (record_id,),
        ).fetchone()

        return record_to_dict(row)


def delete_record(record_id: int):
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        return cursor.rowcount > 0


def create_records_bulk(items: list[RecordCreate]):
    with closing(get_connection()) as connection, connection:
        connection.execute("BEGIN")
        return [insert_record(connection, item) for item in items]
