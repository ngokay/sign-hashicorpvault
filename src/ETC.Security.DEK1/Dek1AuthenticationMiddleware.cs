using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace ETC.Security.DEK1;

public sealed class Dek1AuthenticationMiddleware(RequestDelegate next)
{
    public const string SignatureHeader = "X-DEK1-Signature";
    public const string ExpireHeader = "X-DEK1-Expire";

    public async Task InvokeAsync(HttpContext context, IDek1SignatureService signatures, IOptions<Dek1Options> options)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            await next(context);
            return;
        }

        var signature = context.Request.Headers[SignatureHeader].ToString();
        var expiryText = context.Request.Headers[ExpireHeader].ToString();
        if (string.IsNullOrWhiteSpace(signature) ||
            !DateTimeOffset.TryParse(expiryText, CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var expiresAt) || expiresAt.Offset != TimeSpan.Zero)
        {
            await WriteUnauthorized(context, "DEK1 signature is invalid");
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var skew = TimeSpan.FromSeconds(options.Value.ClockSkewSeconds);
        if (expiresAt <= now)
        {
            await WriteUnauthorized(context, "DEK1 authentication request has expired");
            return;
        }

        if (expiresAt > now.AddMinutes(options.Value.ExpireMinutes).Add(skew))
        {
            await WriteUnauthorized(context, "DEK1 signature is invalid");
            return;
        }

        context.Request.EnableBuffering();
        if (context.Request.ContentLength > options.Value.MaxBodyBytes)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return;
        }

        await using var body = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) > 0)
        {
            if (body.Length + read > options.Value.MaxBodyBytes)
            {
                context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                context.Request.Body.Position = 0;
                return;
            }
            await body.WriteAsync(buffer.AsMemory(0, read), context.RequestAborted);
        }
        context.Request.Body.Position = 0;

        var bodyHash = Convert.ToHexString(SHA256.HashData(body.GetBuffer().AsSpan(0, checked((int)body.Length))));
        var requestTarget = $"{context.Request.PathBase}{context.Request.Path}{context.Request.QueryString}";
        var canonical = string.Join('\n', context.Request.Method.ToUpperInvariant(), requestTarget, expiryText, bodyHash);
        if (!signatures.Verify(canonical, signature))
        {
            await WriteUnauthorized(context, "DEK1 signature is invalid");
            return;
        }

        await next(context);
    }

    private static async Task WriteUnauthorized(HttpContext context, string message)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.ContentType = "application/json";
        await JsonSerializer.SerializeAsync(context.Response.Body,
            new { success = false, message }, cancellationToken: context.RequestAborted);
    }
}
