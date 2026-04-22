using System.IO;
using System.Security.Claims;
using Amazon.Rekognition;
using Amazon.S3;
using Amazon.SimpleSystemsManagement;
using Amazon.SimpleSystemsManagement.Model;
using Bookstore.Common;
using Bookstore.Data;
using Bookstore.Data.FileServices;
using Bookstore.Data.ImageResizeService;
using Bookstore.Data.ImageValidationServices;
using Bookstore.Data.Repositories;
using Bookstore.Domain;
using Bookstore.Domain.Addresses;
using Bookstore.Domain.Books;
using Bookstore.Domain.Carts;
using Bookstore.Domain.Customers;
using Bookstore.Domain.Offers;
using Bookstore.Domain.Orders;
using Bookstore.Domain.ReferenceData;
using Bookstore.Web;
using Bookstore.Web.Helpers;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using NLog;
using NLog.AWS.Logger;
using NLog.Config;
using NLog.Web;
using NLog.Targets;

// ---------------------------------------------------------------------------
// 1. Bootstrap configuration
// ---------------------------------------------------------------------------
var builder = WebApplication.CreateBuilder(args);

// Make the IConfiguration instance available to legacy code that still calls
// ConfigurationManager.Configuration[key] (e.g. BookstoreConfiguration).
Bookstore.Web.ConfigurationManager.Configuration = builder.Configuration;

// ---------------------------------------------------------------------------
// 2. AWS SSM parameter loading (replaces ConfigurationSetup.ConfigureConfiguration)
//    Pull parameters into IConfiguration so all downstream code can read them.
// ---------------------------------------------------------------------------
var rootPath = "/" + Constants.AppName;

if (builder.Configuration["Services/Database"] == "aws")
{
    using var client = new AmazonSimpleSystemsManagementClient();
    var request = new GetParameterRequest
    {
        Name = $"{rootPath}/Database/ConnectionStrings/BookstoreDatabaseConnection"
    };
    var response = client.GetParameterAsync(request).Result;
    // Inject the retrieved value so IConfiguration picks it up
    builder.Configuration[$"ConnectionStrings:BookstoreDatabaseConnection"] =
        response.Parameter.Value;
}

if (builder.Configuration["Services/Authentication"] == "aws")
{
    using var authClient = new AmazonSimpleSystemsManagementClient();
    var request = new GetParametersByPathRequest
    {
        Path = $"{rootPath}/Authentication/",
        Recursive = true
    };
    var response = authClient.GetParametersByPathAsync(request).Result;
    foreach (var parameter in response.Parameters)
    {
        var key = parameter.Name.Replace($"{rootPath}/", string.Empty);
        builder.Configuration[key] = parameter.Value;
    }
}

if (builder.Configuration["Services/FileService"] == "aws")
{
    using var fileClient = new AmazonSimpleSystemsManagementClient();
    var request = new GetParametersByPathRequest
    {
        Path = $"{rootPath}/Files/",
        Recursive = true
    };
    var response = fileClient.GetParametersByPathAsync(request).Result;
    foreach (var parameter in response.Parameters)
    {
        var key = parameter.Name.Replace($"{rootPath}/", string.Empty);
        builder.Configuration[key] = parameter.Value;
    }
}

// ---------------------------------------------------------------------------
// 3. Logging (replaces LoggingSetup.ConfigureLogging + Global.asax Application_Error)
// ---------------------------------------------------------------------------
var nlogConfig = new LoggingConfiguration();
NLog.Targets.Target loggingTarget;

if (builder.Configuration["Services/LoggingService"] == "aws")
{
    loggingTarget = new AWSTarget { LogGroup = Constants.AppName };
}
else
{
    loggingTarget = new DebuggerTarget();
}

nlogConfig.AddTarget("bookstore", loggingTarget);
nlogConfig.LoggingRules.Add(new LoggingRule("*", NLog.LogLevel.Info, loggingTarget));
LogManager.Configuration = nlogConfig;

builder.Logging
    .ClearProviders()
    .AddNLog(nlogConfig);

// ---------------------------------------------------------------------------
// 4. MVC + global filters (replaces FilterConfig.RegisterGlobalFilters)
// ---------------------------------------------------------------------------
builder.Services
    .AddControllersWithViews(options =>
    {
        // HandleErrorAttribute equivalent: UseExceptionHandler middleware covers this.
        // AuthorizeAttribute: apply globally so every controller action requires auth.
        options.Filters.Add(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute));
    })
    .AddRazorRuntimeCompilation();

// ---------------------------------------------------------------------------
// 5. Authentication (replaces AuthenticationSetup.ConfigureAuthentication)
// ---------------------------------------------------------------------------
if (builder.Configuration["Services/Authentication"] == "aws")
{
    // Cognito OpenID Connect path
    builder.Services
        .AddAuthentication(options =>
        {
            options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
        })
        .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme)
        .AddOpenIdConnect(OpenIdConnectDefaults.AuthenticationScheme, options =>
        {
            options.ClientId = builder.Configuration["Authentication/Cognito/LocalClientId"];
            options.MetadataAddress = builder.Configuration["Authentication/Cognito/MetadataAddress"];
            options.ResponseType = Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectResponseType.Code;
            options.UsePkce = true;   // replaces RedeemCode = true
            options.Scope.Clear();
            options.Scope.Add("openid");
            options.Scope.Add("profile");
            options.SaveTokens = true;
            options.UseTokenLifetime = false;
            options.TokenValidationParameters = new TokenValidationParameters
            {
                NameClaimType = "cognito:username",
                RoleClaimType = "cognito:groups"
            };
            options.Events = new OpenIdConnectEvents
            {
                OnRedirectToIdentityProvider = context =>
                {
                    // Build the redirect URI from the current request
                    var request = context.Request;
                    context.ProtocolMessage.RedirectUri =
                        $"{request.Scheme}://{request.Host}/signin-oidc";
                    return Task.CompletedTask;
                },
                OnAuthorizationCodeReceived = context =>
                {
                    var request = context.Request;
                    context.TokenEndpointRequest!.RedirectUri =
                        $"{request.Scheme}://{request.Host}/signin-oidc";
                    return Task.CompletedTask;
                },
                OnTokenValidated = async context =>
                {
                    var service = context.HttpContext.RequestServices
                        .GetRequiredService<ICustomerService>();

                    var identity = (ClaimsIdentity)context.Principal!.Identity!;

                    var dto = new CreateOrUpdateCustomerDto(
                        identity.GetSub(),
                        identity.Name!,
                        identity.FindFirst(c => c.Type.Contains("givenname"))?.Value ?? string.Empty,
                        identity.FindFirst(c => c.Type.Contains("surname"))?.Value ?? string.Empty);

                    await service.CreateOrUpdateCustomerAsync(dto);
                }
            };
        });
}
else
{
    // Local authentication path: cookie only; the LocalAuthenticationMiddleware
    // sets the ClaimsPrincipal on each request.
    builder.Services
        .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
        .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
        {
            options.LoginPath = "/Authentication/Login";
        });

    // Register the local middleware so the DI container can resolve it.
    builder.Services.AddScoped<LocalAuthenticationMiddleware>();
}

// ---------------------------------------------------------------------------
// 6. Dependency injection (replaces DependencyInjectionSetup.ConfigureDependencyInjection)
//    Using Microsoft.Extensions.DependencyInjection (replaces Autofac ContainerBuilder).
// ---------------------------------------------------------------------------

// --- Services ---
builder.Services.AddScoped<IBookService, BookService>();
builder.Services.AddScoped<IOrderService, OrderService>();
builder.Services.AddScoped<IReferenceDataService, ReferenceDataService>();
builder.Services.AddScoped<IOfferService, OfferService>();
builder.Services.AddScoped<ICustomerService, CustomerService>();
builder.Services.AddScoped<IAddressService, AddressService>();
builder.Services.AddScoped<IShoppingCartService, ShoppingCartService>();
builder.Services.AddScoped<IImageResizeService, ImageResizeService>();

// --- Database context ---
var connectionString = builder.Configuration.GetConnectionString("BookstoreDatabaseConnection");
builder.Services.AddScoped<ApplicationDbContext>(_ =>
    new ApplicationDbContext(connectionString!));

// --- Repositories ---
builder.Services.AddScoped<ICustomerRepository, CustomerRepository>();
builder.Services.AddScoped<IAddressRepository, AddressRepository>();
builder.Services.AddScoped<IBookRepository, BookRepository>();
builder.Services.AddScoped<IOfferRepository, OfferRepository>();
builder.Services.AddScoped<IShoppingCartRepository, ShoppingCartRepository>();
builder.Services.AddScoped<IOrderRepository, OrderRepository>();
builder.Services.AddScoped<IReferenceDataRepository, ReferenceDataRepository>();

// --- Generic paginated list ---
builder.Services.AddScoped(typeof(IPaginatedList<>), typeof(PaginatedList<>));

// --- File service ---
if (builder.Configuration["Services/FileService"] == "aws")
{
    builder.Services.AddScoped<IAmazonS3>(_ => new AmazonS3Client());
    builder.Services.AddScoped<IFileService, S3FileService>();
}
else
{
    // wwwroot/Content mirrors the legacy ~/Content path
    var webRootPath = Path.Combine(
        Directory.GetCurrentDirectory(), "wwwroot", "Content");
    builder.Services.AddSingleton<IFileService>(
        new LocalFileService(webRootPath));
}

// --- Image validation service ---
if (builder.Configuration["Services/ImageValidationService"] == "aws")
{
    builder.Services.AddScoped<IAmazonRekognition>(_ => new AmazonRekognitionClient());
    builder.Services.AddScoped<IImageValidationService, RekognitionImageValidationService>();
}
else
{
    builder.Services.AddScoped<IImageValidationService, LocalImageValidationService>();
}

// IHttpContextAccessor — required by LocalAuthenticationMiddleware
builder.Services.AddHttpContextAccessor();

// ---------------------------------------------------------------------------
// 7. Build the application
// ---------------------------------------------------------------------------
var app = builder.Build();

// ---------------------------------------------------------------------------
// 8. Middleware pipeline
//    Order mirrors the conventional ASP.NET Core pipeline and preserves the
//    original OWIN pipeline ordering from Startup.cs / App_Start files.
// ---------------------------------------------------------------------------
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    // Replaces FilterConfig HandleErrorAttribute + Global.asax Application_Error
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

// Global error logging — mirrors Application_Error NLog behaviour
app.Use(async (context, next) =>
{
    try
    {
        await next(context);
    }
    catch (Exception ex)
    {
        var logger = LogManager.GetCurrentClassLogger();
        logger.Error(ex);
        throw; // re-throw so UseExceptionHandler can still handle it
    }
});

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();

// For the local auth path, run the LocalAuthenticationMiddleware in the pipeline
// so it sets the ClaimsPrincipal before UseAuthorization inspects it.
if (app.Configuration["Services/Authentication"] != "aws")
{
    app.UseMiddleware<LocalAuthenticationMiddleware>();
}

app.UseAuthorization();

// ---------------------------------------------------------------------------
// 9. Routing (replaces RouteConfig.RegisterRoutes + Area registration)
//    BundleConfig is intentionally omitted — static assets are served directly
//    from wwwroot via UseStaticFiles() above.
// ---------------------------------------------------------------------------
app.MapControllerRoute(
    name: "areas",
    pattern: "{area:exists}/{controller=Home}/{action=Index}/{id?}",
    defaults: new { },
    constraints: new { }
);

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}"
);

app.Run();

// ---------------------------------------------------------------------------
// ConfigurationManager shim — keeps any code still referencing
// ConfigurationManager.Configuration[key] working without modification.
// ---------------------------------------------------------------------------
namespace Bookstore.Web
{
    public static class ConfigurationManager
    {
        public static Microsoft.Extensions.Configuration.IConfiguration Configuration { get; set; } = null!;
    }
}
