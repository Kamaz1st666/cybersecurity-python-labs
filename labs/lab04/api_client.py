import os

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class ApiClientError(RuntimeError):
    """Помилка отримання відповіді NVD."""


def build_headers() -> dict[str, str]:
    """Формування заголовків HTTP-запиту."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()

    if api_key:
        headers["apiKey"] = api_key

    return headers


def fetch_response(cve_id: str) -> object:
    """Отримання JSON-відповіді від NVD."""
    try:
        response = requests.get(
            NVD_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=(3.05, 10),
            allow_redirects=False,
        )
        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise ApiClientError("Перевищено час очікування") from None

    except requests.exceptions.ConnectionError:
        raise ApiClientError("Помилка з'єднання з NVD") from None

    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        raise ApiClientError(f"HTTP-помилка: {status}") from None

    except requests.exceptions.RequestException:
        raise ApiClientError("Помилка мережевого запиту") from None

    if response.status_code != 200:
        raise ApiClientError(f"Неочікуваний HTTP-статус: {response.status_code}")

    try:
        return response.json()
    except ValueError:
        raise ApiClientError("Некоректний JSON від NVD") from None
