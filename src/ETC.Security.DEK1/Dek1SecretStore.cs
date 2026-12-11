using System.Security.Cryptography;
using System.Text;

namespace ETC.Security.DEK1;

public sealed class Dek1SecretStore : IDek1SecretStore
{
    private byte[]? _secret;

    public bool IsInitialized => Volatile.Read(ref _secret) is not null;

    public string GetSecretValue()
    {
        var secret = Volatile.Read(ref _secret)
            ?? throw new InvalidOperationException("DEK1 secret store has not been initialized.");
        return Encoding.UTF8.GetString(secret);
    }

    public byte[] ComputeHmac(ReadOnlySpan<byte> message)
    {
        var secret = Volatile.Read(ref _secret)
            ?? throw new InvalidOperationException("DEK1 secret store has not been initialized.");
        return HMACSHA256.HashData(secret, message);
    }

    internal void Initialize(string secret)
    {
        var bytes = Encoding.UTF8.GetBytes(secret);
        if (bytes.Length < 32)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidOperationException("Vault DEK1 SecretKey must contain at least 32 UTF-8 bytes.");
        }

        if (Interlocked.CompareExchange(ref _secret, bytes, null) is not null)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidOperationException("DEK1 secret store can only be initialized once.");
        }
    }
}
