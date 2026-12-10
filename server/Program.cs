using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using Longan.Server.Data;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

var dataDirectory = builder.Configuration["LONGAN_DATA_DIRECTORY"]
    ?? Path.Combine(builder.Environment.ContentRootPath, "App_Data");
Directory.CreateDirectory(dataDirectory);

var connectionString = builder.Configuration.GetConnectionString("Longan")
    ?? $"Data Source={Path.Combine(dataDirectory, "longan.db")}";

builder.Services.AddDbContext<ApplicationDbContext>(options => options.UseSqlite(connectionString));

builder.Services
    .AddIdentity<IdentityUser, IdentityRole>(options =>
    {
        options.Password.RequiredLength = 12;
        options.Password.RequireDigit = true;
        options.Password.RequireLowercase = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireNonAlphanumeric = true;
        options.Lockout.AllowedForNewUsers = true;
        options.Lockout.MaxFailedAccessAttempts = 5;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
        options.User.RequireUniqueEmail = false;
    })
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.Name = "__Host-Longan.Auth";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.Path = "/";
    options.ExpireTimeSpan = TimeSpan.FromHours(8);
    options.SlidingExpiration = true;
    options.Events.OnRedirectToLogin = context =>
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    };
    options.Events.OnRedirectToAccessDenied = context =>
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    };
});

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("WorkAccess", policy =>
        policy.RequireRole("Administrator", "Recorder"));
    options.AddPolicy("AdministratorOnly", policy =>
        policy.RequireRole("Administrator"));
});

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    options.Cookie.Name = "__Host-Longan.Csrf";
    options.Cookie.HttpOnly = false;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.Path = "/";
});

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("login", httpContext =>
    {
        var key = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 5,
            Window = TimeSpan.FromMinutes(15),
            QueueLimit = 0,
            AutoReplenishment = true
        });
    });
});

builder.Services.AddDataProtection();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseHttpsRedirection();

app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    context.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    context.Response.Headers["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
    await next();
});

app.Use(async (context, next) =>
{
    if (context.Request.ContentLength is > 5_242_880)
    {
        context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
        return;
    }
    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

await InitializeDatabaseAsync(app.Services, app.Configuration);

app.MapGet("/api/health", () => Results.Ok(new { status = "ok", service = "Longan.Server" }))
    .AllowAnonymous();

app.MapGet("/api/security/csrf", (HttpContext context, IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(context);
    return Results.Ok(new { requestToken = tokens.RequestToken });
}).AllowAnonymous();

app.MapPost("/api/auth/login", async (
    LoginRequest request,
    HttpContext context,
    IAntiforgery antiforgery,
    SignInManager<IdentityUser> signInManager,
    UserManager<IdentityUser> userManager) =>
{
    if (!await IsAntiforgeryValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid security token." });

    var username = request.Username.Trim();
    var user = await userManager.FindByNameAsync(username);
    if (user is null)
        return Results.Unauthorized();

    var result = await signInManager.PasswordSignInAsync(
        user, request.Password, isPersistent: false, lockoutOnFailure: true);

    if (!result.Succeeded)
        return Results.Unauthorized();

    var roles = await userManager.GetRolesAsync(user);
    return Results.Ok(new { username = user.UserName, roles });
})
.AllowAnonymous()
.RequireRateLimiting("login");

app.MapPost("/api/auth/logout", async (
    HttpContext context,
    IAntiforgery antiforgery,
    SignInManager<IdentityUser> signInManager) =>
{
    if (!await IsAntiforgeryValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid security token." });

    await signInManager.SignOutAsync();
    return Results.NoContent();
}).RequireAuthorization("WorkAccess");

app.MapGet("/api/auth/me", async (
    ClaimsPrincipal principal,
    UserManager<IdentityUser> userManager) =>
{
    var user = await userManager.GetUserAsync(principal);
    if (user is null) return Results.Unauthorized();

    return Results.Ok(new
    {
        username = user.UserName,
        roles = await userManager.GetRolesAsync(user)
    });
}).RequireAuthorization("WorkAccess");

app.MapGet("/api/longan/data", async (ApplicationDbContext db) =>
{
    var document = await db.LonganDocuments.AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1);
    if (document is null)
        return Results.Content(EmptyLonganData, "application/json");

    return Results.Content(document.Payload, "application/json");
}).RequireAuthorization("WorkAccess");

app.MapPut("/api/longan/data", async (
    SaveLonganRequest request,
    ClaimsPrincipal principal,
    HttpContext context,
    IAntiforgery antiforgery,
    ApplicationDbContext db) =>
{
    if (!await IsAntiforgeryValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid security token." });

    if (!ValidateLonganData(request.Data, out var validationError))
        return Results.BadRequest(new { error = validationError });

    var document = await db.LonganDocuments.SingleOrDefaultAsync(x => x.Id == 1);
    if (document is null)
    {
        if (request.ExpectedVersion != 0)
            return Results.Conflict(new { error = "Data version changed. Reload before saving." });

        document = new LonganDocument { Id = 1, Payload = EmptyLonganData };
        db.LonganDocuments.Add(document);
    }

    if (document.Version != request.ExpectedVersion)
        return Results.Conflict(new { error = "Data version changed. Reload before saving.", currentVersion = document.Version });

    var isAdministrator = principal.IsInRole("Administrator");
    if (!isAdministrator && !SameRates(document.Payload, request.Data))
        return Results.Forbid();

    document.Payload = request.Data.RootElement.GetRawText();
    document.Version++;
    document.UpdatedAtUtc = DateTime.UtcNow;
    document.UpdatedBy = principal.Identity?.Name ?? "unknown";

    db.AuditEvents.Add(new AuditEvent
    {
        CreatedAtUtc = DateTime.UtcNow,
        UserName = document.UpdatedBy,
        Action = "longan.data.updated",
        DataVersion = document.Version,
        IpAddress = context.Connection.RemoteIpAddress?.ToString()
    });

    await db.SaveChangesAsync();
    return Results.Ok(new { version = document.Version, updatedAtUtc = document.UpdatedAtUtc });
}).RequireAuthorization("WorkAccess");

app.MapGet("/api/admin/users", async (UserManager<IdentityUser> users) =>
{
    var result = new List<object>();
    foreach (var user in await users.Users.AsNoTracking().ToListAsync())
    {
        result.Add(new
        {
            username = user.UserName,
            roles = await users.GetRolesAsync(user),
            locked = user.LockoutEnd is not null && user.LockoutEnd > DateTimeOffset.UtcNow
        });
    }
    return Results.Ok(result);
}).RequireAuthorization("AdministratorOnly");

app.MapPost("/api/admin/users", async (
    CreateUserRequest request,
    HttpContext context,
    IAntiforgery antiforgery,
    UserManager<IdentityUser> users,
    ApplicationDbContext db) =>
{
    if (!await IsAntiforgeryValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid security token." });

    var role = request.Role.Trim();
    if (role is not ("Administrator" or "Recorder"))
        return Results.BadRequest(new { error = "Role must be Administrator or Recorder." });

    var user = new IdentityUser { UserName = request.Username.Trim() };
    var created = await users.CreateAsync(user, request.Password);
    if (!created.Succeeded)
        return Results.BadRequest(new { errors = created.Errors.Select(x => x.Description) });

    var assigned = await users.AddToRoleAsync(user, role);
    if (!assigned.Succeeded)
    {
        await users.DeleteAsync(user);
        return Results.Problem("Could not assign the requested role.");
    }

    db.AuditEvents.Add(new AuditEvent
    {
        CreatedAtUtc = DateTime.UtcNow,
        UserName = context.User.Identity?.Name ?? "unknown",
        Action = "account.created",
        IpAddress = context.Connection.RemoteIpAddress?.ToString(),
        Details = $"Created {role} account."
    });
    await db.SaveChangesAsync();

    return Results.Created($"/api/admin/users/{Uri.EscapeDataString(user.UserName!)}",
        new { username = user.UserName, role });
}).RequireAuthorization("AdministratorOnly");

app.MapGet("/api/admin/audit", async (int? take, ApplicationDbContext db) =>
{
    var count = Math.Clamp(take ?? 50, 1, 200);
    var events = await db.AuditEvents.AsNoTracking()
        .OrderByDescending(x => x.Id)
        .Take(count)
        .Select(x => new
        {
            x.Id, x.CreatedAtUtc, x.UserName, x.Action,
            x.DataVersion, x.IpAddress, x.Details
        })
        .ToListAsync();

    return Results.Ok(events);
}).RequireAuthorization("AdministratorOnly");

app.Run();

static async Task InitializeDatabaseAsync(IServiceProvider services, IConfiguration configuration)
{
    using var scope = services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    await db.Database.EnsureCreatedAsync();

    var roles = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
    foreach (var role in new[] { "Administrator", "Recorder" })
    {
        if (!await roles.RoleExistsAsync(role))
            await roles.CreateAsync(new IdentityRole(role));
    }

    var username = configuration["LONGAN_ADMIN_USERNAME"];
    var password = configuration["LONGAN_ADMIN_PASSWORD"];
    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        return;

    var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
    if (await users.FindByNameAsync(username) is not null)
        return;

    var admin = new IdentityUser { UserName = username.Trim() };
    var created = await users.CreateAsync(admin, password);
    if (!created.Succeeded)
    {
        var message = string.Join("; ", created.Errors.Select(x => x.Description));
        throw new InvalidOperationException($"Could not create initial administrator: {message}");
    }

    var assigned = await users.AddToRoleAsync(admin, "Administrator");
    if (!assigned.Succeeded)
        throw new InvalidOperationException("Could not assign Administrator role to the initial account.");
}

static async Task<bool> IsAntiforgeryValidAsync(HttpContext context, IAntiforgery antiforgery)
{
    try
    {
        await antiforgery.ValidateRequestAsync(context);
        return true;
    }
    catch (AntiforgeryValidationException)
    {
        return false;
    }
}

static bool ValidateLonganData(JsonDocument data, out string error)
{
    var root = data.RootElement;
    if (root.ValueKind != JsonValueKind.Object)
    {
        error = "Data must be a JSON object.";
        return false;
    }

    if (!root.TryGetProperty("appVersion", out var version) ||
        version.ValueKind != JsonValueKind.Number ||
        !version.TryGetInt32(out var versionNumber) ||
        versionNumber != 2)
    {
        error = "Unsupported Longan data version. Expected appVersion 2.";
        return false;
    }

    foreach (var name in new[]
    {
        "workers", "assignments", "attendance", "sessions",
        "workRecords", "baskets", "inspections", "activity"
    })
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Array)
        {
            error = $"Invalid Longan data: {name} must be an array.";
            return false;
        }
    }

    if (!root.TryGetProperty("settings", out var settings) ||
        settings.ValueKind != JsonValueKind.Object ||
        !settings.TryGetProperty("rates", out var rates) ||
        rates.ValueKind != JsonValueKind.Object)
    {
        error = "Invalid Longan settings or rates.";
        return false;
    }

    error = "";
    return true;
}

static bool SameRates(string existingJson, JsonDocument incoming)
{
    try
    {
        using var existing = JsonDocument.Parse(existingJson);
        var oldRates = existing.RootElement.GetProperty("settings").GetProperty("rates");
        var newRates = incoming.RootElement.GetProperty("settings").GetProperty("rates");
        return JsonNode.DeepEquals(
            JsonNode.Parse(oldRates.GetRawText()),
            JsonNode.Parse(newRates.GetRawText()));
    }
    catch (Exception)
    {
        return false;
    }
}

const string EmptyLonganData = """
{
  "appVersion": 2,
  "workers": [],
  "assignments": [],
  "attendance": [],
  "sessions": [],
  "workRecords": [],
  "baskets": [],
  "inspections": [],
  "activity": [],
  "settings": {
    "lang": "th",
    "rates": { "small": 0, "medium": 0, "large": 0 }
  }
}
""";

record LoginRequest(string Username, string Password);
record SaveLonganRequest(JsonDocument Data, long ExpectedVersion);
record CreateUserRequest(string Username, string Password, string Role);
