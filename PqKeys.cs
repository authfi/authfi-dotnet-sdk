using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AuthFI;

/// <summary>
/// The post-quantum JWS algorithms AuthFI issues: pure ML-DSA-44 (FIPS 204, empty context) and the composite
/// ML-DSA-44 plus Ed25519. The composite checks both halves over one message representative and accepts only when
/// both pass; a signature of any other length is refused. Every failure is <c>false</c>, never an exception.
/// </summary>
internal static class PqKeys
{
    public const string MlDsa44 = "ML-DSA-44";
    public const string Composite = "ML-DSA-44-Ed25519";

    internal const int MlDsaPublicKey = 1312;
    internal const int MlDsaSignature = 2420;
    internal const int Ed25519PublicKey = 32;
    internal const int Ed25519Signature = 64;

    private static readonly byte[] Label = System.Text.Encoding.ASCII.GetBytes("COMPSIG-MLDSA44-Ed25519-SHA512");
    private static readonly byte[] Prefix = System.Text.Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025");

    private static readonly string[] PrivateMembers = { "priv", "d", "p", "q", "dp", "dq", "qi", "k", "seed" };

    /// <summary>True when <paramref name="alg"/> is a post-quantum algorithm this SDK verifies.</summary>
    public static bool IsPq(string alg) => alg == MlDsa44 || alg == Composite;

    /// <summary>The public key length a key of this algorithm must have, or -1 for an unknown algorithm.</summary>
    public static int PublicKeySize(string alg) => alg switch
    {
        MlDsa44 => MlDsaPublicKey,
        Composite => MlDsaPublicKey + Ed25519PublicKey,
        _ => -1,
    };

    /// <summary>Verifies a signature with an application context of at most 255 bytes; a JWS always uses the empty one.</summary>
    public static bool Verify(string alg, byte[] pub, byte[] message, byte[] signature, byte[]? context = null)
    {
        try
        {
            context ??= Array.Empty<byte>();
            if (context.Length > 255 || pub.Length != PublicKeySize(alg)) return false;
            if (alg == MlDsa44)
                return signature.Length == MlDsaSignature && MlDsa(pub, message, context, signature);
            if (alg != Composite || signature.Length != MlDsaSignature + Ed25519Signature) return false;

            var mp = Representative(message, context);
            var pq = MlDsa(pub[..MlDsaPublicKey], mp, Label, signature[..MlDsaSignature]);
            var ed = Ed25519(pub[MlDsaPublicKey..], mp, signature[MlDsaSignature..]);
            return pq & ed;
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return false;
        }
    }

    private static byte[] Representative(byte[] message, byte[] context)
    {
        var digest = SHA512.HashData(message);
        var o = new byte[Prefix.Length + Label.Length + 1 + context.Length + digest.Length];
        var at = 0;
        Prefix.CopyTo(o, at); at += Prefix.Length;
        Label.CopyTo(o, at); at += Label.Length;
        o[at++] = (byte)context.Length;
        context.CopyTo(o, at); at += context.Length;
        digest.CopyTo(o, at);
        return o;
    }

    internal static bool MlDsa(byte[] pub, byte[] message, byte[] context, byte[] signature)
    {
        var key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, pub);
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_44, false);
        signer.Init(false, new ParametersWithContext(key, context));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.VerifySignature(signature);
    }

    private static bool Ed25519(byte[] pub, byte[] message, byte[] signature)
    {
        var signer = new Ed25519Signer();
        signer.Init(false, new Ed25519PublicKeyParameters(pub, 0));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.VerifySignature(signature);
    }

    /// <summary>
    /// Builds the key from an AKP JWK of the PQ key set, or null when it is not a usable signature key: the wrong
    /// <c>kty</c>, an algorithm this SDK does not verify, a missing kid or alg, a public key of the wrong length,
    /// <c>use</c> other than sig, or any private member.
    /// </summary>
    public static VerificationKey? FromJwk(JsonElement jwk)
    {
        try
        {
            if (jwk.ValueKind != JsonValueKind.Object) return null;
            foreach (var member in PrivateMembers)
                if (jwk.TryGetProperty(member, out _)) return null;
            string? S(string n) => jwk.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var kid = S("kid");
            var alg = S("alg");
            var use = S("use");
            var pubText = S("pub");
            if (S("kty") != "AKP" || string.IsNullOrEmpty(kid) || alg is null || !IsPq(alg) || pubText is null) return null;
            if (use is not null && use != "sig") return null;
            var pub = B64.Decode(pubText);
            if (pub.Length != PublicKeySize(alg)) return null;
            MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, pub[..MlDsaPublicKey]); // refuses a malformed key now, not per token
            return new VerificationKey
            {
                Kid = kid,
                Algorithms = new HashSet<string> { alg },
                Verify = (a, data, sig) => Verify(a, pub, data, sig),
            };
        }
        catch (Exception e) when (e is FormatException or ArgumentException or JsonException or InvalidOperationException or CryptographicException)
        {
            return null;
        }
    }
}
