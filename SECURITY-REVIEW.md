# Security review — EventManagementSystem

Scope: `EventManagementAPI_sp.zip` (ASP.NET Core 8 API) and `ems-frontend.zip` (Angular 19).
Source lives inside the two zip archives, so fixes are applied to the files inside those archives.

## Critical — fixed in this PR

| # | Issue | Where | Fix |
|---|-------|-------|-----|
| 1 | **Entire API was anonymous.** Every `[Authorize]` attribute was commented out, so any unauthenticated caller could list users, delete users, create/update/delete events and locations, read tickets, book/cancel tickets and read notifications. | all `Controllers/*.cs` | Re-enabled the attributes, added `[Authorize]` at controller level for Booking/Location/Notification/Feedback/Ticket/Category/Users/Events, and `[AllowAnonymous]` only on register-user, login and public event reads. |
| 2 | **Privilege escalation:** `POST /api/users/register-admin` was public — anyone could create an Admin account. | `UsersController` | Now `[Authorize(Roles = "Admin")]`. |
| 3 | **Hardcoded secrets committed:** JWT signing key `ThisIsASecureKeyWithAtLeast32Characters!` and the SQL Server connection string in `appsettings.json`. | `appsettings.json` | Values emptied; app now fails fast at startup if `Jwt:Key` is missing or < 32 bytes. Supply via `Jwt__Key` / `ConnectionStrings__DefaultConnection` env vars or `dotnet user-secrets`. **The old key must be considered compromised — rotate it; all previously issued tokens are forgeable.** |
| 4 | **IDOR:** `update-self/{id}`, `details/{id}` and `edit-details/{id}` took the user id from the URL with no ownership check. | `UsersController` | Added `IsSelfOrAdmin(id)` check based on the `NameIdentifier` claim; returns 403 otherwise. |
| 5 | **Password hashes exposed:** `GET /api/users/all` returned full `User` entities including bcrypt hashes. | `UsersController` | Projects to a DTO without `Password`. |
| 6 | **Swagger UI exposed in every environment**, including production. | `Program.cs` | Swagger/SwaggerUI registered only when `app.Environment.IsDevelopment()`. Also added `UseHttpsRedirection()`. |
| 7 | **Unvalidated input:** register/login/edit DTOs had no validation attributes (any string accepted as email, empty/1-char passwords). | `Models/DTOs/*` | Added `[Required]`, `[EmailAddress]`, `[Phone]`, length constraints (password min 8). `[ApiController]` enforces them automatically. |
| 8 | **Broken auth on the client:** the Angular app stored the JWT but never sent it — no `Authorization` header was attached to any request, so enabling auth on the API would break the app. | `src/main.ts`, new `src/app/interceptors/auth.interceptor.ts` | Added an `HttpInterceptorFn` that attaches `Bearer <token>` and registered it via `provideHttpClient(withInterceptors(...))`. |
| 9 | Invalid `[Authorize(Policy = "UserOnly")]` — no such policy is registered, so those endpoints would have thrown at runtime once auth was enabled. | `FeedbackController` | Replaced with `[Authorize(Roles = "User")]`. |

## Not vulnerable (checked)

- **SQL injection:** all raw SQL goes through `FromSqlRaw`/`ExecuteSqlRaw` with `SqlParameter` objects (`UserService`, `LocationService`, `CategoryServices`, `NotificationServices`) — no string concatenation or interpolation of user input into SQL.
- **CORS:** the policy was already limited to `http://localhost:4200` (no `AllowAnyOrigin`). Made it configurable via `Cors:AllowedOrigins` so production origins don't require a code change.
- **Password storage:** bcrypt (`BCrypt.Net-Next`) with per-password salt.
- **Debug endpoints:** none beyond Swagger (item 6).

## Remaining recommendations (not fixed here)

- **Vulnerable dependencies:** `@angular/core` and `@angular/compiler` are pinned to 19.2.14 in `package-lock.json`; 7 high-severity XSS advisories are fixed in 19.2.25. `npm audit fix` does not resolve them because of peer constraints with `@angular-devkit/build-angular` 19.2.x — bump the whole Angular 19.2 toolchain together (`npx ng update @angular/core@19 @angular/cli@19`) and re-run `npm audit --omit=dev`. Dev-only deps (karma/webpack-dev-server chain) add another 57 advisories.
- **Frontend admin registration** (`/auth/organizer-register` → `registerAdmin`) now fails by design: admin accounts must be created by an existing admin. Seed the first admin directly in the database, or add an explicit invitation flow.
- Remaining IDOR surface: booking, ticket, notification and feedback endpoints still take `userId` from the route/body. They are no longer anonymous, but an authenticated user can still pass another user's id. They should derive the user id from the token claim like `UsersController` now does.
- `.vs/`, `obj/` and `bin/` artifacts are committed inside the API archive; they should be excluded.
- Tokens are stored in `localStorage`, which is readable by any XSS payload; httpOnly cookies are preferable.
- JWT lifetime uses `DateTime.Now` (local time) rather than `DateTime.UtcNow`.
