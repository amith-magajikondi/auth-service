# Auth Service

Auth service I built to get hands-on with Spring Security 6. Covers JWT with refresh token rotation, OAuth2 login via Google/GitHub, RBAC with permission scopes, Redis rate limiting, and audit logging. Part of a larger microservices project.

---

## Features
- JWT Engine
- OAuth2 Social Login
- RBAC with Role Hierarchy
- Rate Limiting
- Audit Logging

---

## Tech Stack

| Layer | Technology |
|---|---|
| Framework | Spring Boot 3.2, Spring Security 6 |
| Auth | JJWT 0.12, Spring OAuth2 Client |
| Database | PostgreSQL 16 + Spring Data JPA |
| Cache / Rate Limit | Redis 7 + Spring Data Redis |
| Migrations | Flyway |
| Build | Maven, Java 21 |
| Containerization | Docker, Docker Compose |

---

## Getting Started

### Prerequisites
- Docker & Docker Compose
- Java 21 (for local dev)
- Google and GitHub OAuth2 credentials (optional)

### Run with Docker Compose

```bash
# Create .env file
cp .env.example .env
# Fill in GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET

docker-compose up -d
```

### Run Locally

```bash
# Start dependencies only
docker-compose up -d postgres redis

# Run the app
./mvnw spring-boot:run
```

---

## API Reference

### Authentication

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/v1/auth/register` | None | Register new user |
| POST | `/api/v1/auth/login` | None | Login, receive tokens |
| POST | `/api/v1/auth/refresh` | None | Rotate refresh token |
| POST | `/api/v1/auth/logout` | Bearer | Revoke all tokens |

### Users

| Method | Endpoint | Required Permission | Description |
|---|---|---|---|
| GET | `/api/v1/users/me` | Authenticated | Current user profile |
| GET | `/api/v1/users` | `user:read` + ADMIN | List all users |
| GET | `/api/v1/users/{id}` | `user:read` | Get user by ID |
| DELETE | `/api/v1/users/{id}` | `user:delete` | Delete user |

### Audit

| Method | Endpoint | Required Permission | Description |
|---|---|---|---|
| GET | `/api/v1/audit` | `audit:read` | Paginated audit log |
| GET | `/api/v1/audit/users/{id}` | `audit:read` | Audit log for user |

### OAuth2

```
GET /oauth2/authorize/google   → Redirects to Google
GET /oauth2/authorize/github   → Redirects to GitHub
GET /oauth2/callback/{provider} → Handled internally, redirects with JWT
```

---

## Integration with Other Services

This service is designed to be the identity provider for the broader microservices platform. Other services can:

1. **Validate JWTs** using the shared secret (or via a public key endpoint).
2. **Trust embedded claims** — roles and permissions are embedded in the access token, so downstream services don't need to call back to the auth service on every request.
3. **Use the `/users/me` endpoint** as a token introspection fallback.