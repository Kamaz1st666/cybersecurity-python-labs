import sqlite3

from fastapi import APIRouter, HTTPException, Path, Response

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get("", response_model=list[CategoryRead])
def get_categories():
    return repository.get_categories()


@router.post("", response_model=CategoryRead, status_code=201)
def create_category(data: CategoryCreate):
    try:
        return repository.create_category(data)
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Категорія з такою назвою вже існує",
        ) from error


@router.delete("/{category_id}", status_code=204)
def delete_category(category_id: int = Path(gt=0)):
    try:
        deleted = repository.delete_category(category_id)
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Категорія містить записи",
        ) from error

    if not deleted:
        raise HTTPException(
            status_code=404,
            detail="Категорію не знайдено",
        )

    return Response(status_code=204)
