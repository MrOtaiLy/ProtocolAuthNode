# Protocol Node

High-performance authentication system built with Rust. Focused on memory safety, low-level security, and modern cryptographic standards.

## Security Implementation

- Argon2id password hashing resistant to GPU brute-force
- JWT authentication via HttpOnly and Secure cookies
- Anti-CSRF protection requiring custom headers for state changes
- Atomic database operations using SQLx with SQLite WAL mode
- Server-side session revocation through token versioning
- Native TLS/SSL encryption integrated with rustls

## Technical Stack

- Backend: Axum web framework
- Runtime: Tokio asynchronous platform
- Database: SQLx async toolkit
- Cryptography: argon2, jsonwebtoken, validator
- Frontend: Vanilla JS/CSS Deep Dark Interface

## Deployment

1. Environment Configuration
   Create a .env file:
   DATABASE_URL="sqlite:protocol.db"
   JWT_SECRET="your_secure_random_key"
2. Certificates
   Place localhost.pem and localhost-key.pem in the root directory for HTTPS support.
3. Execution
   cargo run --release

## Project Structure

- src/main.rs: Asynchronous core logic
- static/index.html: Single-page application interface
- protocol.db: Optimized storage

---

# Protocol Node (RU)

Высокопроизводительная система авторизации на языке Rust. Спроектирована с упором на безопасность памяти, системную защиту и современные криптографические стандарты.

## Реализация безопасности

- Хеширование паролей Argon2id с защитой от перебора на GPU
- JWT-авторизация через HttpOnly и Secure куки
- Защита от CSRF через обязательную проверку кастомных заголовков
- Атомарные операции с базой данных через SQLx в режиме SQLite WAL
- Механизм аннулирования сессий через версионность токенов
- Нативная поддержка TLS/SSL через библиотеку rustls

## Технологический стек

- Бэкенд: Веб-фреймворк Axum
- Среда исполнения: Асинхронная платформа Tokio
- База данных: Инструментарий SQLx
- Криптография: argon2, jsonwebtoken, validator
- Фронтенд: Минималистичный интерфейс на чистом JS/CSS

## Развертывание

1. Конфигурация окружения
   Создайте файл .env:
   DATABASE*URL="sqlite:protocol.db"
   JWT_SECRET="ваш*секретный_ключ"
2. Сертификаты
   Разместите localhost.pem и localhost-key.pem в корневой папке для работы HTTPS.
3. Запуск
   cargo run --release

## Структура проекта

- src/main.rs: Ядро асинхронной логики
- static/index.html: Интерфейс одностраничного приложения
- protocol.db: Оптимизированное хранилище данных
