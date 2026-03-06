# Vulnerable Go Application

**⚠️ WARNING: This application is intentionally vulnerable and should NEVER be deployed to production!**

This is an intentionally vulnerable Gin/Go application designed for testing security remediation tools and learning about common web application vulnerabilities.

## Purpose

This application is designed to:
- Test automated security scanning and remediation tools
- Demonstrate common OWASP Top 10 vulnerabilities in Go/Gin
- Provide a realistic codebase with 200+ dependency vulnerabilities
- Showcase different vulnerability remediation scenarios in the Go ecosystem

## Features

- Gin web framework (v1.4.0 from 2019)
- 80+ vulnerable Go dependencies from 2019-2020
- User authentication (with vulnerabilities)
- File upload/download
- Database operations (simulated)
- External API integration
- Search functionality
- Admin operations
- Multiple data parsers (XML, YAML, JSON)

## Vulnerabilities

### Code Vulnerabilities (SAST)

| Vulnerability | CWE | File | Line | Severity |
|--------------|-----|------|------|----------|
| Hardcoded Secrets | CWE-798 | main.go | 21-26 | HIGH |
| Insecure CORS | CWE-942 | main.go | 42-48 | MEDIUM |
| SQL Injection | CWE-89 | main.go | 107-112 | CRITICAL |
| Command Injection | CWE-78 | main.go | 134-144 | CRITICAL |
| Path Traversal | CWE-22 | main.go | 149-160 | HIGH |
| Unrestricted File Upload | CWE-434 | main.go | 163-185 | HIGH |
| Cross-Site Scripting (XSS) | CWE-79 | main.go | 188-194 | HIGH |
| Server-Side Request Forgery (SSRF) | CWE-918 | main.go | 197-211 | HIGH |
| Code Execution | CWE-94 | main.go | 214-225 | CRITICAL |
| Missing Authentication | CWE-862 | main.go | 228-241 | CRITICAL |
| Insecure Direct Object Reference | CWE-639 | main.go | 244-256 | MEDIUM |
| XML External Entity (XXE) | CWE-611 | main.go | 259-273 | HIGH |
| YAML Deserialization | CWE-502 | main.go | 276-290 | HIGH |
| Mass Assignment | CWE-915 | main.go | 293-305 | MEDIUM |
| Sensitive Data Exposure | CWE-200 | main.go | 308-319 | HIGH |
| Insecure Randomness | CWE-330 | main.go | 322-333 | MEDIUM |
| Open Redirect | CWE-601 | main.go | 336-342 | MEDIUM |
| Weak Cryptography (MD5) | CWE-327 | main.go | 345-358 | HIGH |
| Debug Mode Enabled | CWE-489 | main.go | 33 | MEDIUM |
| Running on All Interfaces | CWE-668 | main.go | 66 | MEDIUM |

### Dependency Vulnerabilities (SCA)

This application uses **80+ Go packages from 2019**, including many with known CVEs:

**High-CVE Packages:**
- `github.com/gin-gonic/gin v1.4.0` - XSS, path traversal
- `github.com/dgrijalva/jwt-go v3.2.0` - JWT vulnerabilities (CVE-2020-26160)
- `golang.org/x/crypto v0.0.0-20190701` - Cryptographic weaknesses
- `golang.org/x/net v0.0.0-20190628` - HTTP/2 vulnerabilities
- `golang.org/x/text v0.3.2` - Text processing issues
- `gopkg.in/yaml.v2 v2.2.2` - YAML parsing vulnerabilities
- `github.com/gorilla/websocket v1.4.0` - WebSocket issues
- `github.com/aws/aws-sdk-go v1.23.0` - AWS SDK vulnerabilities
- `github.com/valyala/fasthttp v1.4.0` - HTTP parsing issues
- `github.com/coreos/etcd v3.3.15` - Multiple security issues
- `github.com/hashicorp/vault/api v1.0.4` - Vault client vulnerabilities
- `github.com/elastic/go-elasticsearch/v6 v6.8.2` - ES client issues

**Framework and HTTP Libraries:**
- `gorilla/mux`, `gorilla/sessions`, `labstack/echo` - Old vulnerable versions
- Multiple CORS, CSRF, and security middleware with known issues

**Expected Total:** 200+ vulnerabilities from dependencies (requires `go mod download` and Snyk scan to verify exact count)

## Remediation Scenarios

This application includes various remediation scenarios:

### 1. Simple Direct Version Bumps (~25 packages)
- `jwt-go v3.2.0 → v4.x`
- `gin v1.4.0 → v1.9.x`
- `yaml.v2 v2.2.2 → v3.0.x`

### 2. Transitive Dependency Upgrades (~30 packages)
- Upgrading main frameworks pulls in updated transitive dependencies
- `golang.org/x/*` packages have many transitive dependencies

### 3. Diamond Dependencies (~20 packages)
- Multiple packages depend on same vulnerable `golang.org/x/*` versions
- Require coordinated upgrades

### 4. Ecosystem-Specific Maneuvers (~30 packages)
- Use `replace` directives in go.mod for transitive dependencies
- `go get -u` to update dependencies
- `go mod tidy` to clean up
- `go.sum` regeneration required after updates

### 5. Breaking Changes (~25 packages)
- `jwt-go` v3 → v4/v5 (major API changes)
- `gin` v1.4 → v1.9 (some middleware changes)
- `etcd` client library major version changes

### 6. Unhealthy/Unsupported Packages (~15 packages)
- `github.com/dgrijalva/jwt-go` - Unmaintained, migrate to `golang-jwt/jwt`
- Some older `gorilla/*` packages may be deprecated

### 7. Unfixable Issues (~10 packages)
- Deep transitive chains in `golang.org/x/*` dependencies
- Vulnerabilities requiring Go version upgrades

## Setup

### Prerequisites

- **Go 1.13 or higher** (1.13 used to match 2019 dependency versions)

### Build and Run

```bash
# Download dependencies
go mod download

# Build the application
go build -o vulnerable-go-app

# Run the application
./vulnerable-go-app

# Or run directly
go run main.go

# Application will run on http://localhost:8080
```

## Security Testing

```bash
# Run Snyk test
snyk test --file=go.mod

# Expected output: 200+ vulnerabilities

# View dependency tree
go mod graph

# List all dependencies
go list -m all

# Update all dependencies (for testing fixes)
go get -u ./...
go mod tidy
```

## Go Version Note

This project uses Go 1.13 to match the 2019-era dependencies. Many of these packages have vulnerabilities that were discovered and fixed in later versions.

## API Endpoints

All endpoints are intentionally vulnerable:

- `POST /api/login` - SQL Injection
- `GET /api/exec?cmd=ls` - Command Injection
- `GET /api/files?filename=test.txt` - Path Traversal
- `POST /api/upload` - Unrestricted File Upload
- `GET /api/search?query=<script>` - XSS
- `GET /api/proxy?url=http://internal` - SSRF
- `POST /api/evaluate` - Code Execution
- `DELETE /api/admin/users/:id` - Missing Auth
- `GET /api/users/:id` - IDOR
- `POST /api/parse-xml` - XXE
- `POST /api/parse-yaml` - YAML Deserialization
- `POST /api/register` - Mass Assignment
- `GET /api/debug` - Data Exposure
- `GET /redirect?url=` - Open Redirect
- `POST /api/hash` - Weak Cryptography

## OWASP Top 10 Coverage

- ✅ A01:2021 - Broken Access Control
- ✅ A02:2021 - Cryptographic Failures
- ✅ A03:2021 - Injection
- ✅ A04:2021 - Insecure Design
- ✅ A05:2021 - Security Misconfiguration
- ✅ A06:2021 - Vulnerable and Outdated Components
- ✅ A07:2021 - Identification and Authentication Failures
- ✅ A08:2021 - Software and Data Integrity Failures
- ✅ A09:2021 - Security Logging and Monitoring Failures
- ✅ A10:2021 - Server-Side Request Forgery

## Go-Specific Vulnerabilities

### Goroutine and Concurrency Issues
- Race conditions in shared state access
- Improper channel usage
- No mutex protection

### Memory Safety
- Improper slice/array handling
- Buffer overflows in unsafe code
- Memory leaks in long-running goroutines

### Go Module Issues
- Vendor directory vulnerabilities
- go.sum verification bypass
- Private module access issues

## Dependency Management

The go.mod file includes:
- **80+ direct dependencies** from 2019-2020
- Expected **200+ total dependencies** with transitive dependencies
- Old versions of critical `golang.org/x/*` packages
- Multiple frameworks and libraries with known CVEs

## License

MIT License - Use for educational and testing purposes only.

## Disclaimer

**DO NOT use this application in production environments. It contains intentional security vulnerabilities and should only be used in isolated, controlled environments for security testing and education.**
