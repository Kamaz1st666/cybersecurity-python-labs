import json
from http.client import HTTPConnection
from urllib.parse import urlencode
from uuid import uuid4


def request(method, path, expected, data=None):
    connection = HTTPConnection("127.0.0.1", 8000, timeout=10)

    try:
        body = json.dumps(data) if data is not None else None
        headers = {"Content-Type": "application/json"}

        connection.request(method, path, body, headers)
        response = connection.getresponse()
        content = response.read()

        if response.status != expected:
            raise RuntimeError(
                f"{method} {path}: {response.status}, expected {expected}"
            )

        print(f"OK {response.status} {method} {path}")
        return json.loads(content) if content else None
    finally:
        connection.close()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    prefix = "T15-" + uuid4().hex[:6]

    def item(suffix, **changes):
        return {
            "code": prefix + suffix,
            "title": "Test risk record",
            "category_id": 1,
            "value": 8.5,
            "status": "new",
        } | changes

    request("GET", "/ping", 200)
    request("GET", "/student", 200)
    request("GET", "/categories", 200)

    base = request("GET", "/records?limit=100", 200)
    print("Initial records:", len(base))

    created = request("POST", "/records", 201, item("-CRUD"))
    path = f"/records/{created['id']}"

    request("GET", path, 200)
    request("PUT", path, 200, item("-CRUD", status="done"))
    request("DELETE", path, 204)
    request("GET", path, 404)

    request("GET", "/records?category_id=1&status=new&limit=1&offset=1", 200)
    request("GET", "/records?limit=0", 422)

    for changes in [
        {"value": -1},
        {"value": 11},
        {"title": ""},
        {"status": "invalid"},
    ]:
        request("POST", "/records", 422, item("-BAD", **changes))

    request("POST", "/records", 404, item("-FK", category_id=99999))
    request("POST", "/records", 409, item("-DUP", code="V15-01"))

    request("POST", "/categories", 409, {"name": "updates"})
    request("DELETE", "/categories/1", 409)

    category = request("POST", "/categories", 201, {"name": prefix})
    request("DELETE", f"/categories/{category['id']}", 204)

    batch = request(
        "POST",
        "/records/bulk",
        201,
        [item("-A"), item("-B")],
    )

    for record in batch:
        request("GET", f"/records/{record['id']}", 200)

    before = request("GET", "/records?limit=100", 200)

    request(
        "POST",
        "/records/bulk",
        409,
        [item("-ROLL1"), item("-DUP", code="V15-01")],
    )

    after = request("GET", "/records?limit=100", 200)
    check(before == after, "Rollback failed")
    print("Duplicate rollback:", len(before), "->", len(after))

    request(
        "POST",
        "/records/bulk",
        404,
        [item("-ROLL2"), item("-FK", category_id=99999)],
    )

    after = request("GET", "/records?limit=100", 200)
    check(before == after, "Rollback failed")
    print("Foreign key rollback:", len(before), "->", len(after))

    query = urlencode({"q": "' OR 1=1 --"})
    result = request("GET", "/records?" + query, 200)
    check(result == [], "Unexpected search result")

    for record in batch:
        request("DELETE", f"/records/{record['id']}", 204)

    final = request("GET", "/records?limit=100", 200)
    check(base == final, "Initial records changed")

    print("ALL API TESTS PASSED")


if __name__ == "__main__":
    main()
