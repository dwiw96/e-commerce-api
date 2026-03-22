using ECommerce.API.Shared.Interface;
using Isopoh.Cryptography.Argon2;

namespace ECommerce.API.Features.Auth;

/// <summary>
/// Argon2id password hashing — memory-hard, resistant to GPU and ASIC attacks.
/// Preferred over BCrypt (not memory-hard) and PBKDF2 (not memory-hard) per OWASP 2024.
///
/// Encoded format (stored in DB):
///   $argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>
///
/// The encoded string is self-describing — algorithm version, memory cost,
/// time cost, and parallelism are embedded. This enables transparent migration:
/// detect old parameters on login, re-hash if needed, persist the new hash.
///
/// Current parameters (OWASP minimum for interactive logins, 2024):
///   Memory: 64 MB  — most important parameter for memory-hardness
///   Iterations: 3  — time cost multiplier
///   Parallelism: 4 — matches typical server core count; adjust to your hardware
///
/// Trade-off: ~200–400ms per hash at these settings. Acceptable for login.
/// If server is heavily loaded, reduce to m=19456 (19 MB) before reducing t.
/// </summary>
public sealed class PasswordHasher : IPasswordHasher
{
    /// <summary>
    /// Current algorithm version tag embedded in all new hashes.
    /// Increment when parameters change to enable NeedsRehash detection.
    /// </summary>
    private const int MemoryCost    = 65536; // 64 MB
    private const int TimeCost      = 3;
    private const int Parallelism   = 4;
    private const int HashLength    = 32;    // 256 bits
 
    /// <summary>
    /// Pre-computed hash used for timing-attack mitigation when the user does not exist.
    /// Ensures password verification always runs (constant time), even for non-existent accounts.
    /// </summary>
    public static readonly string DummyHash = new PasswordHasher().Hash("__dummy_password_never_valid__");
 
    public string Hash(string plaintext)
    {
        var config = BuildConfig(plaintext);
        return Argon2.Hash(config);
    }

    public (bool IsValid, bool NeedsRehash) Verify(string plaintext, string storedHash)
    {
        var isValid = Argon2.Verify(storedHash, plaintext);
        if (!isValid) 
            return (false, false);
 
        // Detect if hash was created with older parameters — signal caller to re-hash
        var needsRehash = !storedHash.Contains($"m={MemoryCost},t={TimeCost},p={Parallelism}");
        return (true, needsRehash);
    }
 
    private static Argon2Config BuildConfig(string plaintext) => new()
    {
        Type            = Argon2Type.HybridAddressing, // Argon2id
        Version         = Argon2Version.Nineteen,
        MemoryCost      = MemoryCost,
        TimeCost        = TimeCost,
        Lanes           = Parallelism,
        Threads         = Parallelism,
        Password        = System.Text.Encoding.UTF8.GetBytes(plaintext),
        HashLength      = HashLength,
        Salt            = GenerateSalt(),
    };

    private static byte[] GenerateSalt()
    {
        var salt = new byte[16];
        System.Security.Cryptography.RandomNumberGenerator.Fill(salt);
        return salt;
    }
}