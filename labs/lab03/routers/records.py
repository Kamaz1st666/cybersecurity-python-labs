import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response

from labs.lab03 import repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, Status

router = APIRouter(prefix="/records", tags=["Records"])


def integrity_error(exc):
    message = str(exc)

    if "UNIQUE" in message:
        return HTTPException(409, "Запис із таким кодом вже існує")

    if "FOREIGN KEY" in message:
        return HTTPException(404, "Категорію не знайдено")

    return HTTPException(422, "Некоректні дані")


@router.get("", response_model=list[RecordRead])
def list_records(
    category_id: Annotated[int | None, Query(gt=0)] = None,
    status: Status | None = None,
    min_value: Annotated[float | None, Query(ge=0, le=10)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    return repository.get_records(category_id, status, min_value, q, limit, offset)


@router.post("", status_code=201, response_model=RecordRead)
def create_record(data: RecordCreate):
    try:
        return repository.create_record(data)
    except sqlite3.IntegrityError as exc:
        raise integrity_error(exc) from exc


@router.post("/bulk", status_code=201, response_model=list[RecordRead])
def create_records_bulk(
    items: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
):
    try:
        return repository.create_records_bulk(items)
    except sqlite3.IntegrityError as exc:
        raise integrity_error(exc) from exc


@router.get("/{record_id}", response_model=RecordRead)
def get_record(record_id: Annotated[int, Path(gt=0)]):
    record = repository.get_record(record_id)

    if record is None:
        raise HTTPException(404, "Запис не знайдено")

    return record


@router.put("/{record_id}", response_model=RecordRead)
def replace_record(
    record_id: Annotated[int, Path(gt=0)],
    data: RecordReplace,
):
    try:
        record = repository.replace_record(record_id, data)
    except sqlite3.IntegrityError as exc:
        raise integrity_error(exc) from exc

    if record is None:
        raise HTTPException(404, "Запис не знайдено")

    return record


@router.delete("/{record_id}", status_code=204)
def delete_record(record_id: Annotated[int, Path(gt=0)]):
    if not repository.delete_record(record_id):
        raise HTTPException(404, "Запис не знайдено")

    return Response(status_code=204)
