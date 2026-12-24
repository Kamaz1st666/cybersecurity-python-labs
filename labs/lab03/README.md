\# Лабораторна робота №3



\## Реєстр ризиків налаштування робочих станцій



Студент: Руських Гліб Володимирович  

Група: КБ-21з  

Варіант: 15



Розроблено REST API для обліку результатів аудиту

налаштувань робочих станцій на основі FastAPI та SQLite.



Категорії: updates, permissions, protection.

Оцінка ризику становить від 0 до 10 балів.

Порогове значення — 8.0.



\## Запуск



З кореневої директорії репозиторію виконати:



```bash

python -m pip install -r requirements.txt

python -m labs.lab03.seed

python -m uvicorn labs.lab03.main:app --reload

```



Swagger UI: http://127.0.0.1:8000/docs



\## Приклади запитів



\- GET /ping

\- GET /student

\- GET /categories

\- GET /records

\- GET /records?min\_value=8

\- GET /records?category\_id=1\&status=new\&limit=2



Реалізовано створення, читання, редагування та видалення

записів, фільтрацію і пакетне додавання з використанням

транзакцій.



\## Перевірка



Після запуску сервера в іншому терміналі виконати:



```bash

python -m labs.lab03.verify\_api

```



Файл бази даних створюється локально та не додається до Git.

