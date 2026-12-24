JWT Authentication System

A simple, secure, production-ready authentication system built with Rust (Actix-web) and SQLite, featuring JWT-based authentication, refresh tokens, and protected API routes.

Features

- User Registration & Login with secure password hashing
- JWT-based authentication with access & refresh tokens
- Token refresh mechanism
- Token revocation (logout)
- Protected API routes with middleware
- SQLite database persistence
- Comprehensive error handling
- RESTful API design
- CORS support ready
- Environment-based configuration

Prerequisites

- Rust 1.70+ (Install Rust)
- SQLite3 development libraries
- Python 3.8+ (for testing client)

Installing SQLite

Ubuntu/Debian:

```bash
sudo apt-get install libsqlite3-dev
```

Fedora/RHEL:

```bash
sudo dnf install sqlite-devel
```

macOS (Homebrew):

```bash
brew install sqlite
```

Quick Start

1. Clone and Build

```bash
# Clone the repository
git clone https://gitHub.com/Austin-rgb/auth-service
cd jwt-auth-system

# Build the project
cargo build --release

# Run signer process
cargo run --bin hs256_signer &

# Run web service 
cargo run --bin jwt-auth-service
```

2. Configuration

Create a .env file in the project root:

```env
# Server Configuration
HOST=127.0.0.1
PORT=8080

# Database Configuration
DATABASE_URL=sqlite:auth.db?mode=rwc

# JWT Configuration
JWT_SECRET=your-super-secret-key-change-this-in-production
ACCESS_TOKEN_EXPIRY_MINUTES=15
REFRESH_TOKEN_EXPIRY_DAYS=7
```

Important: Change JWT_SECRET to a strong, random string in production!

3. Run the Server

```bash
# Development mode
cargo run

# Production mode
cargo run --release
```

You should see:

```
Connecting to database: sqlite:auth.db?mode=rwc
Database initialized successfully
Starting server on http://127.0.0.1:8080
```

API Endpoints

Authentication Endpoints

Method Endpoint Description Auth Required
POST /api/auth/register Register new user No
POST /api/auth/login Login user No
POST /api/auth/refresh Refresh access token No
POST /api/auth/logout Logout (revoke refresh token) No

Protected Endpoints

Method Endpoint Description Auth Required
GET /api/protected Access protected data Yes (Access Token)
POST /api/logout-all Logout from all devices Yes (Access Token)

API Reference

1. Register User

Endpoint: POST /api/auth/register

Request Body:

```json
{
  "username": "johndoe",
  "password": "securepassword123"
}
```

Success Response (201 Created):

```json
{
  "success": true,
  "message": "User 'johndoe' registered successfully",
  "data": null
}
```

Error Responses:

· 400 Bad Request - Missing/invalid fields
· 409 Conflict - Username already exists
· 500 Internal Server Error - Server error

2. Login User

Endpoint: POST /api/auth/login

Request Body:

```json
{
  "username": "johndoe",
  "password": "securepassword123"
}
```

Success Response (200 OK):

```json
{
  "success": true,
  "message": "Login successful",
  "data": {
    "access_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
    "refresh_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
    "token_type": "Bearer",
    "expires_in": 900
  }
}
```

Error Responses:

· 400 Bad Request - Missing/invalid fields
· 401 Unauthorized - Invalid credentials
· 500 Internal Server Error - Server error

3. Refresh Tokens

Endpoint: POST /api/auth/refresh

Request Body:

```json
{
  "refresh_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9..."
}
```

Success Response (200 OK):

```json
{
  "success": true,
  "message": "Token refreshed successfully",
  "data": {
    "access_token": "new_access_token_here...",
    "refresh_token": "new_refresh_token_here...",
    "token_type": "Bearer",
    "expires_in": 900
  }
}
```

Error Responses:

· 400 Bad Request - Missing refresh token
· 401 Unauthorized - Invalid/expired/revoked refresh token
· 500 Internal Server Error - Server error

4. Logout

Endpoint: POST /api/auth/logout

Request Body:

```json
{
  "refresh_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9..."
}
```

Success Response (200 OK):

```json
{
  "success": true,
  "message": "Logout successful",
  "data": {
    "message": "Logged out successfully"
  }
}
```

5. Access Protected Route

Endpoint: GET /api/protected

Headers:

```
Authorization: Bearer <access_token>
```

Success Response (200 OK):

```json
{
  "success": true,
  "message": "Protected data retrieved successfully",
  "data": {
    "username": "johndoe",
    "user_id": "uuid-here",
    "message": "Access granted to protected route"
  }
}
```

Error Responses:

· 401 Unauthorized - Missing/invalid/expired token

6. Logout All Devices

Endpoint: POST /api/logout-all

Headers:

```
Authorization: Bearer <access_token>
```

Success Response (200 OK):

```json
{
  "success": true,
  "message": "Logout from all devices successful",
  "data": {
    "message": "Logged out from all devices successfully"
  }
}
```

Token Flow

```
┌─────────────┐     Register/Login     ┌─────────────┐
│             │───────────────────────>│             │
│   Client    │                        │   Server    │
│             │<───────────────────────│             │
└─────────────┘   Access + Refresh     └─────────────┘
         │              Tokens                 │
         │                                     │
         │ Access Protected Routes             │
         │────────────────────────────────────>│
         │                                     │
         │ Access Token Expires (15 min)       │
         │                                     │
         │ Refresh Tokens                      │
         │────────────────────────────────────>│
         │                                     │
         │ New Access + Refresh Tokens         │
         │<────────────────────────────────────│
         │                                     │
         │ Logout                              │
         │────────────────────────────────────>│
         │                                     │
         │ Refresh Token Revoked               │
         │                                     │
```

Testing

Using Python Test Client

1. Install Python dependencies:

```bash
pip install requests
```

1. Run comprehensive tests:

```bash
python test_client.py
```

1. Run in interactive mode:

```bash
python test_client.py --interactive
```

1. Test specific endpoints:

```bash
# Register user
python test_client.py --register testuser password123

# Login and access protected route
python test_client.py --login testuser password123 --protected

# Test with custom server URL
python test_client.py --url http://localhost:8080
```

Using cURL

```bash
# Register
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "password": "password123"}'

# Login
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "password": "password123"}'

# Access protected route (replace TOKEN with actual token)
curl http://localhost:8080/api/protected \
  -H "Authorization: Bearer TOKEN"

# Refresh tokens
curl -X POST http://localhost:8080/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "REFRESH_TOKEN"}'

# Logout
curl -X POST http://localhost:8080/api/auth/logout \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "REFRESH_TOKEN"}'
```

Project Structure

```
jwt-auth-system/
├── src/
│   ├── main.rs              # Application entry point
│   ├── auth/mod.rs          # Authentication logic (JWT, tokens)
│   ├── db/mod.rs            # Database models and operations
│   ├── handlers/mod.rs      # API request handlers
│   ├── middleware/mod.rs    # Authentication middleware
│   └── models/mod.rs        # Data structures (requests/responses)
├── tests/                   # Integration tests
├── .env                     # Environment variables
├── .env.example             # Example environment file
├── Cargo.toml              # Rust dependencies
├── Cargo.lock              # Dependency lock file
└── README.md               # This file
```

Configuration Options

Environment Variables

Variable Description Default
HOST Server host address 127.0.0.1
PORT Server port 8080
DATABASE_URL SQLite database URL sqlite:auth.db?mode=rwc
JWT_SECRET Secret key for JWT signing (Required)
ACCESS_TOKEN_EXPIRY_MINUTES Access token validity in minutes 15
REFRESH_TOKEN_EXPIRY_DAYS Refresh token validity in days 7

Database Modes

1. File-based SQLite (default):
   ```env
   DATABASE_URL=sqlite:/path/to/auth.db?mode=rwc
   ```
2. In-memory SQLite (for testing):
   ```env
   DATABASE_URL=sqlite::memory:
   ```

Security Considerations

1. JWT Secret

· Never commit your JWT secret to version control
· Use a strong, randomly generated secret (minimum 32 characters)
· Consider using a secrets management service in production

2. Password Security

· Passwords are hashed using bcrypt with cost 12
· Minimum password length: 6 characters
· Consider adding additional validation rules in production

3. Token Security

· Access tokens expire in 15 minutes (configurable)
· Refresh tokens expire in 7 days (configurable)
· Refresh tokens can be revoked (logout)
· Use HTTPS in production to prevent token interception

4. Database Security

· SQLite file should have proper file permissions
· Consider using encrypted SQLite in production
· Regular database backups recommended

Deployment

1. Production Build

```bash
# Optimized release build
cargo build --release

# The binary will be at:
./target/release/jwt-auth-system
```

2. Using Systemd (Linux)

Create /etc/systemd/system/auth-service.service:

```ini
[Unit]
Description=JWT Authentication Service
After=network.target

[Service]
Type=simple
User=authuser
WorkingDirectory=/opt/auth-service
ExecStart=/opt/auth-service/jwt-auth-system
Environment="DATABASE_URL=sqlite:/var/lib/auth-service/auth.db"
Environment="JWT_SECRET=your-production-secret-here"
Restart=always

[Install]
WantedBy=multi-user.target
```

3. Docker Deployment

Create Dockerfile:

```dockerfile
FROM rust:1.70 as builder
WORKDIR /usr/src/app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y libsqlite3-0 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/src/app/target/release/jwt-auth-system /usr/local/bin/
COPY --from=builder /usr/src/app/.env.production /app/.env
WORKDIR /app
CMD ["jwt-auth-system"]
```

Monitoring and Logging

The service includes basic logging. For production:

1. Enable verbose logging:

```bash
RUST_LOG=info,actix_web=info cargo run
```

1. Monitor database size:

```bash
ls -lh auth.db
```

1. Check token statistics:

```sql
sqlite3 auth.db "SELECT COUNT(*) as total_tokens, 
       SUM(CASE WHEN revoked THEN 1 ELSE 0 END) as revoked_tokens,
       SUM(CASE WHEN expires_at < datetime('now') THEN 1 ELSE 0 END) as expired_tokens
FROM refresh_tokens;"
```

Troubleshooting

Common Issues

1. "unable to open database file"
   · Ensure write permissions to the database directory
   · Use absolute path: DATABASE_URL=sqlite:/tmp/auth.db
2. "Invalid or expired token"
   · Check token expiration times
   · Verify JWT secret matches between restarts
   · Ensure clock synchronization
3. Server not starting
   · Check if port 8080 is available: netstat -tulpn | grep :8080
   · Verify SQLite is installed
   · Check .env file exists and is properly formatted
4. Build errors
   · Clean build: cargo clean && cargo build
   · Update dependencies: cargo update
   · Check Rust version: rustc --version

Debug Mode

Enable debug logging:

```bash
RUST_LOG=debug cargo run
```

Check database content:

```bash
sqlite3 auth.db ".tables"
sqlite3 auth.db "SELECT * FROM users LIMIT 5;"
sqlite3 auth.db "SELECT COUNT(*), user_id FROM refresh_tokens GROUP BY user_id;"
```

Extending the System

Adding New Features

1. Add User Roles:
   · Add role field to users table
   · Include role in JWT claims
   · Create role-based middleware
2. Email Verification:
   · Add email_verified field
   · Implement email sending
   · Add verification endpoint
3. Password Reset:
   · Add password reset tokens table
   · Implement reset flow
   · Add reset endpoints
4. Rate Limiting:
   · Add middleware for rate limiting
   · Track requests per IP/user

Integration Example

```rust
// Example: Adding to an existing Actix-web application
use jwt_auth_system::middleware::Auth;

App::new()
    .wrap(Auth) // Add authentication middleware
    .configure(jwt_auth_system::routes::config) // Add authentication routes
    .service(your_custom_routes)
```

License

This project is licensed under the MIT License - see the LICENSE file for details.

Support

For issues, questions, or contributions:

1. Check the Troubleshooting section
2. Review existing GitHub issues
3. Create a new issue with detailed information

Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

---

Happy Authenticating! 🔐
