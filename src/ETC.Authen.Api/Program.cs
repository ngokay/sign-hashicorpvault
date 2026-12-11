using ETC.Authen.KeyVault;
using ETC.Security.DEK1;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers()
    .AddJsonOptions(o => o.JsonSerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase);
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

builder.Services.AddAzureKeyVaultSigning(builder.Configuration);
builder.Services.AddDek1(builder.Configuration);

builder.Services.AddHealthChecks();
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 2 * 1024 * 1024);

var app = builder.Build();
if (app.Environment.IsDevelopment()) { app.UseSwagger(); app.UseSwaggerUI(); }
app.UseRouting();
//app.UseMiddleware<Dek1AuthenticationMiddleware>();
app.MapControllers();
app.MapHealthChecks("/health/live").AllowAnonymous();
app.Run();
