using System.Text;
using System.Text.Json;
using ECommerce.API.Features.Auth;
using ECommerce.API.Shared.Config;
using ECommerce.API.Shared.Data;
using ECommerce.API.Shared.Interface;
using FluentValidation;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Configuration
    .AddJsonFile("appsettings.json", optional: false, reloadOnChange: true)
    .AddJsonFile($"appsettings.{builder.Environment.EnvironmentName}.json", optional: true)
    .AddEnvironmentVariables() // ENV vars override appsettings
    .AddUserSecrets<Program>(optional: true); // Dev only

// Database
builder.Services.AddDbContext<AppDbContext>(options => 
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection")));

// ── Strongly-typed options ────────────────────────────────────────────────────
builder.Services.Configure<AuthOptions>(
    builder.Configuration.GetSection(AuthOptions.SectionName));

builder.Services.AddScoped<IUnitOfWork, UnitOfWork>();
builder.Services.AddSingleton<ITokenService, TokenService>();
builder.Services.AddSingleton<IPasswordHasher, PasswordHasher>();
builder.Services.AddSingleton<ITokenBlacklistService, NullTokenBlacklistService>();
builder.Services.AddScoped<AuthService>();
builder.Services.AddValidatorsFromAssemblyContaining<LoginRequestValidator>();

// JWT
var jwtSection = builder.Configuration.GetSection(AuthOptions.SectionName);
var authOptions = jwtSection.Get<AuthOptions>()
            ?? throw new InvalidOperationException("JWT options are not configured.");
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(opt =>
    {
        opt.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateLifetime         = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer              = authOptions.JwtIssuer,
            ValidAudience            = authOptions.JwtAudience,
            IssuerSigningKey         = new SymmetricSecurityKey(
                        Encoding.UTF8.GetBytes(authOptions.JwtSecret)),
            ClockSkew                = TimeSpan.FromSeconds(30),
        };
        
        opt.Events = new JwtBearerEvents
        {
            OnChallenge = ctx =>
            {
                // Customize the response body
                ctx.Response.OnStarting(async () =>
                {
                    ctx.Response.ContentType = "application/json";

                    var isExpired = ctx.AuthenticateFailure 
                        is SecurityTokenExpiredException;

                    var body = JsonSerializer.Serialize(new
                    {
                        code    = isExpired ? "token_expired" : "token_invalid",
                        message = isExpired
                            ? "Token has expired. Please refresh."
                            : "Token is invalid. Please log in again."
                    });

                    await ctx.Response.WriteAsync(body);
                });

                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddOpenApi();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

app.UseAuthentication();

app.UseAuthorization();

app.MapControllers();

app.Run();
