# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Build
dotnet build

# Run API (from repo root)
dotnet run --project src/ECommerce.API

# Run tests
dotnet test

# Run a single test
dotnet test --filter "FullyQualifiedName~TestClassName.TestMethodName"

# Add EF migration
dotnet ef migrations add <MigrationName> --project src/ECommerce.API

# Apply migrations
dotnet ef database update --project src/ECommerce.API

# Swagger UI (development only)
# http://localhost:5281/swagger
```

## Architecture

**Tech stack:** ASP.NET Core 10.0, Entity Framework Core 10.0 with Npgsql (PostgreSQL via Supabase), xUnit for tests, Swashbuckle for Swagger.

**Solution structure:**
- `src/ECommerce.API/` — main Web API project
- `tests/ECommerce.Tests/` — xUnit test project referencing the API project

**Code organization follows a vertical slice / feature-folder pattern:**
- `Features/<FeatureName>/` — domain models, controllers, services per feature (e.g., `Features/Auth/`)
- `Shared/Data/` — `AppDbContext` and EF migrations
- `Shared/Models/` — shared enums/value types used across features

**Key conventions:**
- Primary keys use `Guid.CreateVersion7()` (time-ordered UUIDs)
- Soft delete via `RecordStatus` enum (`Active`, `Inactive`, `Deleted`) — do not hard-delete records
- All entities carry audit fields: `CreatedBy`, `CreatedAt`, `ModifiedBy`, `ModifiedAt`
- Timestamps use `DateTime.UtcNow.AddHours(7)` (UTC+7 / WIB timezone)
- Database defaults set in `AppDbContext.OnModelCreating` (e.g., `CreatedAt` defaults to `now()`, `Status` defaults to `Active`)

**Database:**
- Connection string key is `"DefaultConnection"` in `appsettings.json`
- `appsettings.Development.json` is git-ignored; configure locally as needed
- Cascade delete: `User → RefreshTokens`; Restrict delete: `UserRole → User`

**Current state:** Auth models (`User`, `UserRole`, `RefreshToken`) and migrations exist; no controllers or services for auth are implemented yet. The `WeatherForecastController` is a scaffold placeholder and can be removed.
