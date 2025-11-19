# Scanner Service

Internal service for scanning repositories for vulnerable dependencies.

## Overview

The Scanner Service is an internal microservice that:
- Accepts scan requests from Auth Service (with JWT authentication)
- Clones and analyzes Git repositories
- Detects dependencies from various package managers
- Queries multiple vulnerability databases with fallback logic
- Returns structured vulnerability reports

## Features

- **JWT Authentication**: Validates JWT tokens from Auth Service
- **Multi-Package Manager Support**: npm, pip, Maven, Go, Ruby
- **Fallback Scanning**: OSV → OWASP → NVD → GitHub Advisory
- **Redis Caching**: Cache scan results for 7 days
- **Async Processing**: Non-blocking I/O operations

## Endpoints

### Internal Endpoints

- `POST /internal/scan` - Scan repository for vulnerabilities (requires JWT)
- `GET /health` - Health check

## Vulnerability Sources

1. **OSV-Scanner + OSV.dev API** (Primary - Unlimited, Free)
2. **OWASP Dependency-Check** (Local tool - requires installation)
3. **NVD API** (Free with registration, 50 requests/30 seconds)
4. **GitHub Advisory Database** (Free via GraphQL, Unlimited)

## Environment Variables

See `.env.example` for all required environment variables.

## Running the Service

### Local Development

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

### Docker

```bash
docker build -t scanner-service .
docker run -p 8000:8000 --env-file .env scanner-service
```

## Architecture

The Scanner Service:
1. Validates JWT token from Auth Service
2. Clones the repository
3. Detects and parses dependency files
4. Queries vulnerability sources with fallback logic
5. Caches results in Redis
6. Returns vulnerability findings

## Logging

- All logs use IST (Asia/Kolkata) timezone
- Structured JSON format for application logs
- NTP clock synchronization on startup

