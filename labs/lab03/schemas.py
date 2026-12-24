from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Status = Literal["new", "in_progress", "done"]

CategoryName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=40)
]

RecordCode = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=3, max_length=40)
]

RecordTitle = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=3, max_length=120)
]


class CategoryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: CategoryName


class CategoryRead(CategoryCreate):
    id: int


class RecordCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: RecordCode
    title: RecordTitle
    category_id: int = Field(gt=0, strict=True)
    value: float = Field(ge=0, le=10, strict=True)
    status: Status


class RecordReplace(RecordCreate):
    pass


class RecordRead(RecordCreate):
    id: int
    category_name: str
