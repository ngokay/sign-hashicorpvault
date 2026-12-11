using System.Security.Cryptography;
using System.Text;
using ETC.Security.DEK1;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Xunit;

namespace ETC.Security.DEK1.Tests;

public sealed class Dek1AuthenticationTests
{
    private const string Key = "a-test-only-dek1-key-that-is-at-least-32-bytes";

    [Fact]
    public void SignAndVerify_RoundTripsAndRejectsChangedMessage()
    {
        var service = CreateSignatureService();
        const string message = "POST\n/api/v1/sign\n2026-12-11T12:00:00Z\nE3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        var signature = service.Sign(message);
        var secondSignature = service.Sign(message);

        Assert.NotEqual(signature, secondSignature);
        Assert.True(service.Verify(message, signature));
        Assert.True(service.Verify(message, secondSignature));
        Assert.False(service.Verify("GET\n/api/v1/sign\n2026-12-11T12:00:00Z\nE3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", signature));
        Assert.False(service.Verify("message", "not-base64!"));
    }

    [Fact]
    public void Verify_RejectsArbitrarySignatureWithValidEnvelopeLength()
    {
        var service = CreateSignatureService();
        var arbitraryEnvelope = new byte[49];
        arbitraryEnvelope[0] = 1;

        Assert.False(service.Verify("message", Convert.ToBase64String(arbitraryEnvelope)));
    }

    [Fact]
    public void Verify_RejectsSignatureWithModifiedMac()
    {
        var service = CreateSignatureService();
        var signature = Convert.FromBase64String(service.Sign("message"));
        signature[^1] ^= 0x01;

        Assert.False(service.Verify("message", Convert.ToBase64String(signature)));
    }

    [Fact]
    public async Task Middleware_AcceptsValidRequestAndRestoresBody()
    {
        var service = CreateSignatureService();
        var expiry = DateTimeOffset.UtcNow.AddMinutes(1).ToString("O");
        var bodyBytes = Encoding.UTF8.GetBytes("{\"amount\":10}");
        var bodyHash = Convert.ToHexString(SHA256.HashData(bodyBytes));
        var canonical = $"POST\n/api/v1/sign?mode=raw\n{expiry}\n{bodyHash}";
        var context = CreateContext("POST", "/api/v1/sign", "?mode=raw", expiry, service.Sign(canonical), bodyBytes);
        var reachedNext = false;
        var middleware = new Dek1AuthenticationMiddleware(_ =>
        {
            reachedNext = true;
            Assert.Equal(0, context.Request.Body.Position);
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context, service, Options.Create(new Dek1Options()));

        Assert.True(reachedNext);
    }

    [Fact]
    public async Task Middleware_RejectsExpiredRequestBeforeBusinessLogic()
    {
        var service = CreateSignatureService();
        var expiry = DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O");
        var canonical = $"GET\n/api/v1/sign\n{expiry}\n{Convert.ToHexString(SHA256.HashData([]))}";
        var context = CreateContext("GET", "/api/v1/sign", "", expiry, service.Sign(canonical), []);
        var reachedNext = false;
        var middleware = new Dek1AuthenticationMiddleware(_ =>
        {
            reachedNext = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context, service, Options.Create(new Dek1Options()));

        Assert.False(reachedNext);
        Assert.Equal(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
    }

    [Fact]
    public void EmptySecret_IsRejected()
    {
        var store = new Dek1SecretStore();
        Assert.Throws<InvalidOperationException>(() => store.Initialize(""));
    }

    private static Dek1SignatureService CreateSignatureService() =>
        new(new TestSecretStore(Encoding.UTF8.GetBytes(Key)));

    private static DefaultHttpContext CreateContext(
        string method, string path, string query, string expiry, string signature, byte[] body)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Path = path;
        context.Request.QueryString = new QueryString(query);
        context.Request.Body = new MemoryStream(body);
        context.Request.ContentLength = body.Length;
        context.Response.Body = new MemoryStream();
        context.Request.Headers[ Dek1AuthenticationMiddleware.ExpireHeader ] = expiry;
        context.Request.Headers[ Dek1AuthenticationMiddleware.SignatureHeader ] = signature;
        return context;
    }

    private sealed class TestSecretStore(byte[] key) : IDek1SecretStore
    {
        public bool IsInitialized => true;
        public byte[] ComputeHmac(ReadOnlySpan<byte> message) => HMACSHA256.HashData(key, message);
    }
}
