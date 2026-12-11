using System.Security.Cryptography;
using System.Text;

namespace ETC.Security.DEK1;

public sealed class Dek1SignatureService(IDek1SecretStore secretStore) : IDek1SignatureService
{
    private const int Version = 1;
    private const int SaltLength = 16;
    private const int MacLength = 32;
    private const int EnvelopeLength = 1 + SaltLength + MacLength;

    public string Sign(string message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var messageBytes = Encoding.UTF8.GetBytes(message);
        var signedBytes = new byte[1 + SaltLength + messageBytes.Length];
        var envelope = new byte[EnvelopeLength];
        signedBytes[0] = Version;
        RandomNumberGenerator.Fill(signedBytes.AsSpan(1, SaltLength));
        signedBytes.AsSpan(0, 1 + SaltLength).CopyTo(envelope);
        messageBytes.CopyTo(signedBytes, 1 + SaltLength);

        var mac = secretStore.ComputeHmac(signedBytes);
        mac.CopyTo(envelope, 1 + SaltLength);
        CryptographicOperations.ZeroMemory(messageBytes);
        CryptographicOperations.ZeroMemory(signedBytes);
        CryptographicOperations.ZeroMemory(mac);
        var signature = Convert.ToBase64String(envelope);
        CryptographicOperations.ZeroMemory(envelope);
        return signature;
    }

    public bool Verify(string message, string signature)
    {
        if (message is null || string.IsNullOrWhiteSpace(signature)) return false;

        byte[] supplied;
        try { supplied = Convert.FromBase64String(signature); }
        catch (FormatException) { return false; }

        if (supplied.Length != EnvelopeLength || supplied[0] != Version)
        {
            CryptographicOperations.ZeroMemory(supplied);
            return false;
        }

        var messageBytes = Encoding.UTF8.GetBytes(message);
        var signedBytes = new byte[1 + SaltLength + messageBytes.Length];
        supplied.AsSpan(0, 1 + SaltLength).CopyTo(signedBytes);
        messageBytes.CopyTo(signedBytes, 1 + SaltLength);
        var expected = secretStore.ComputeHmac(signedBytes);
        var isValid = CryptographicOperations.FixedTimeEquals(
            supplied.AsSpan(1 + SaltLength, MacLength), expected);

        CryptographicOperations.ZeroMemory(messageBytes);
        CryptographicOperations.ZeroMemory(signedBytes);
        CryptographicOperations.ZeroMemory(expected);
        CryptographicOperations.ZeroMemory(supplied);
        return isValid;
    }
}
