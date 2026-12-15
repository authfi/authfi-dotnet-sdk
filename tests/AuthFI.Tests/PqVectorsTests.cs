using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace AuthFI.Tests;

/// <summary>Runs the shared composite-token vectors: the same files kernel pqsig and every SDK use.</summary>
public class PqVectorsTests
{
    private const string Issuer = "https://vectors.authfi.test";

    private static string Text(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", name));

    private static JsonNode Load(string name) => JsonNode.Parse(Text(name))!;

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    public static IEnumerable<object[]> Tokens() =>
        Load("tokens.json")["tokens"]!.AsArray().Select(t => new object[] { t!["name"]!.GetValue<string>() });

    private static JsonNode Token(string name) =>
        Load("tokens.json")["tokens"]!.AsArray().Single(t => t!["name"]!.GetValue<string>() == name)!;

    /// <summary>The vectors' issuer served from memory; <see cref="PqStatus"/> other than 200 makes the PQ key set unavailable.</summary>
    private sealed class Issuer_
    {
        public int PqStatus = 200;
        public bool AnnouncePq;
        public JsonArray? ExtraClassical;
        public string? PqHost;
        public StubHandler Handler { get; }

        public Issuer_()
        {
            Handler = new StubHandler(r =>
            {
                var path = r.RequestUri!.AbsolutePath;
                if (path == "/.well-known/oauth-authorization-server")
                {
                    var meta = new JsonObject { ["issuer"] = Issuer, ["jwks_uri"] = Issuer + "/.well-known/jwks.json" };
                    if (AnnouncePq) meta["authfi_pq_jwks_uri"] = (PqHost ?? Issuer) + "/pq/keys.json";
                    return Ok(meta.ToJsonString());
                }
                if (path == "/.well-known/jwks.json")
                {
                    var set = JsonNode.Parse(Text("jwks-classical.json"))!;
                    if (ExtraClassical is not null)
                        foreach (var k in ExtraClassical) set["keys"]!.AsArray().Add(JsonNode.Parse(k!.ToJsonString()));
                    return Ok(set.ToJsonString());
                }
                if (path == "/.well-known/jwks-pq.json" || path == "/pq/keys.json")
                    return PqStatus == 200 ? Ok(Text("jwks-pq.json")) : new HttpResponseMessage((HttpStatusCode)PqStatus);
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
        }

        private static HttpResponseMessage Ok(string body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

        public AuthFIVerifier VerifierWithPin(string[] pin) => Build(pin);

        public AuthFIVerifier Verifier(params string[] algorithms) => Build(algorithms.Length > 0 ? algorithms : null);

        private AuthFIVerifier Build(string[]? algorithms)
        {
            var o = new AuthFIVerifierOptions
            {
                Issuer = Issuer,
                HttpClient = new HttpClient(Handler),
                TimeProvider = new FakeClock(),
                UnknownKidRefetchInterval = TimeSpan.Zero,
            };
            o.Audiences.Add("vectors-api");
            if (algorithms is not null) o.Algorithms = algorithms;
            return new AuthFIVerifier(o);
        }
    }

    private static string[] Allowed() =>
        Load("tokens.json")["allowed_algs"]!.AsArray().Select(a => a!.GetValue<string>()).ToArray();

    [Theory, MemberData(nameof(Tokens))]
    public void Every_vector_token_is_accepted_or_refused_as_recorded(string name)
    {
        var t = Token(name);
        var v = new Issuer_ { PqStatus = t["jwks"]!.GetValue<string>() == "classical" ? 503 : 200 }.Verifier(Allowed());
        var token = t["token"]!.GetValue<string>();
        if (t["valid"]!.GetValue<bool>())
        {
            Assert.Equal("user-1", v.Verify(token).Sub);
        }
        else
        {
            var e = Assert.Throws<AuthFIException>(() => v.Verify(token));
            Assert.True(e.Status is 401 or 503, name);
        }
    }

    [Theory, MemberData(nameof(Tokens))]
    public async Task The_async_path_agrees_with_the_sync_path(string name)
    {
        var t = Token(name);
        var v = new Issuer_ { PqStatus = t["jwks"]!.GetValue<string>() == "classical" ? 503 : 200 }.Verifier(Allowed());
        var token = t["token"]!.GetValue<string>();
        if (t["valid"]!.GetValue<bool>()) Assert.Equal("user-1", (await v.VerifyAsync(token)).Sub);
        else await Assert.ThrowsAsync<AuthFIException>(() => v.VerifyAsync(token));
    }

    private static void Refused(string name, bool pqUp, string code, int status)
    {
        var v = new Issuer_ { PqStatus = pqUp ? 200 : 503 }.Verifier(Allowed());
        var e = Assert.Throws<AuthFIException>(() => v.Verify(Token(name)["token"]!.GetValue<string>()));
        Assert.Equal((code, status), (e.Code, e.Status));
    }

    [Fact]
    public void Refusals_carry_the_stable_codes()
    {
        Refused("composite_against_classical_only_key", true, "token_key_unknown", 401);
        Refused("composite_unknown_kid", true, "token_key_unknown", 401);
        Refused("composite_alg_names_mldsa_key", true, "token_key_unknown", 401);
        Refused("mldsa44_alg_names_composite_key", true, "token_key_unknown", 401);
        Refused("composite_bad_mldsa_half", true, "token_signature_invalid", 401);
        Refused("composite_bad_ed25519_half", true, "token_signature_invalid", 401);
        Refused("composite_halves_swapped", true, "token_signature_invalid", 401);
        Refused("composite_mldsa_half_only", true, "token_signature_invalid", 401);
        Refused("composite_ed25519_half_only", true, "token_signature_invalid", 401);
        Refused("composite_header_with_pure_signature", true, "token_signature_invalid", 401);
        Refused("mldsa44_header_with_composite_signature", true, "token_signature_invalid", 401);
        Refused("composite_pq_jwks_unavailable", false, "jwks_unavailable", 503);
        Refused("mldsa44_only_in_classical_jwks", false, "jwks_unavailable", 503);
        Refused("composite_unknown_crit", true, "token_claims_invalid", 401);
        Refused("composite_expired", true, "token_expired", 401);
        Refused("alg_none", true, "token_signature_invalid", 401);
        Refused("alg_mldsa65_not_allowed", true, "token_signature_invalid", 401);
        Refused("alg_lowercase", true, "token_signature_invalid", 401);
    }

    [Fact]
    public void An_algorithm_outside_the_issuers_allow_list_is_refused_even_with_a_valid_signature()
    {
        var classical = new Issuer_().Verifier("ES256");
        var e = Assert.Throws<AuthFIException>(() => classical.Verify(Token("composite_valid")["token"]!.GetValue<string>()));
        Assert.Equal("token_signature_invalid", e.Code);
        Assert.Throws<AuthFIException>(() => classical.Verify(Token("mldsa44_valid")["token"]!.GetValue<string>()));
        Assert.Equal("user-1", classical.Verify(Token("es256_valid")["token"]!.GetValue<string>()).Sub);

        var pure = new Issuer_().Verifier("ML-DSA-44");
        Assert.Equal("user-1", pure.Verify(Token("mldsa44_valid")["token"]!.GetValue<string>()).Sub);
        Assert.Throws<AuthFIException>(() => pure.Verify(Token("composite_valid")["token"]!.GetValue<string>()));
    }

    [Fact]
    public void By_default_only_the_classical_algorithms_are_accepted()
    {
        var v = new Issuer_().Verifier();
        Assert.Equal("user-1", v.Verify(Token("es256_valid")["token"]!.GetValue<string>()).Sub);
        foreach (var n in new[] { "mldsa44_valid", "composite_valid" })
            Assert.Equal("token_signature_invalid", Assert.Throws<AuthFIException>(() => v.Verify(Token(n)["token"]!.GetValue<string>())).Code);
    }

    [Fact]
    public void The_app_pins_the_algorithm_and_the_token_never_chooses_it()
    {
        var doc = Load("pinning.json");
        var n = 0;
        foreach (var c in doc["cases"]!.AsArray())
        {
            var issuer = new Issuer_ { ExtraClassical = doc["extra_classical_keys"]!.AsArray() };
            var pin = c!["pin"] is JsonArray a ? a.Select(x => x!.GetValue<string>()).ToArray() : Array.Empty<string>();
            var v = issuer.Verifier(pin);
            var name = c["name"]!.GetValue<string>();
            var token = c["token"]!.GetValue<string>();
            if (c["valid"]!.GetValue<bool>())
            {
                Assert.True(v.Verify(token).Sub == "user-1", name);
            }
            else
            {
                var e = Assert.Throws<AuthFIException>(() => v.Verify(token));
                Assert.Equal(("token_signature_invalid", 401), (e.Code, e.Status));
                Assert.Empty(issuer.Handler.Requests); // refused before any key is fetched
            }
            n++;
        }
        Assert.Equal(13, n);
        foreach (var p in doc["invalid_pins"]!.AsArray())
        {
            var pin = p!["pin"]!.AsArray().Select(x => x!.GetValue<string>()).ToArray();
            Assert.Throws<AuthFIConfigurationException>(() => new Issuer_().VerifierWithPin(pin));
        }
    }

    [Fact]
    public void The_allow_list_must_name_supported_algorithms()
    {
        foreach (var bad in new[] { "none", "ML-DSA-65", "HS256", "ml-dsa-44" })
            Assert.Throws<AuthFIConfigurationException>(() => new Issuer_().Verifier("ES256", bad));
    }

    [Fact]
    public void The_pq_key_set_url_announced_in_discovery_is_used_and_must_be_on_the_issuers_host()
    {
        var announced = new Issuer_ { AnnouncePq = true };
        Assert.Equal("user-1", announced.Verifier(Allowed()).Verify(Token("composite_valid")["token"]!.GetValue<string>()).Sub);
        Assert.Contains("/pq/keys.json", announced.Handler.Requests);

        var elsewhere = new Issuer_ { AnnouncePq = true, PqHost = "https://evil.example" };
        var e = Assert.Throws<AuthFIException>(() => elsewhere.Verifier(Allowed()).Verify(Token("composite_valid")["token"]!.GetValue<string>()));
        Assert.Equal("jwks_unavailable", e.Code);
    }

    [Fact]
    public void A_classical_alg_never_reads_the_pq_key_set_and_a_pq_alg_never_reads_the_classical_one()
    {
        var classicalOnly = new Issuer_();
        classicalOnly.Verifier(Allowed()).Verify(Token("es256_valid")["token"]!.GetValue<string>());
        Assert.DoesNotContain("/.well-known/jwks-pq.json", classicalOnly.Handler.Requests);

        var pq = new Issuer_();
        pq.Verifier(Allowed()).Verify(Token("composite_valid")["token"]!.GetValue<string>());
        Assert.DoesNotContain("/.well-known/jwks.json", pq.Handler.Requests);
    }

    [Fact]
    public void Wycheproof_ML_DSA_44_cases()
    {
        var n = 0;
        foreach (var g in Load("kat-wycheproof-mldsa44-verify.json")["groups"]!.AsArray())
        {
            var pub = Hex(g!["publicKey"]!.GetValue<string>());
            foreach (var t in g["tests"]!.AsArray())
            {
                var ok = PqKeys.Verify(PqKeys.MlDsa44, pub, Hex(t!["msg"]!.GetValue<string>()),
                    Hex(t["sig"]!.GetValue<string>()), Hex(t["ctx"]!.GetValue<string>()));
                Assert.True((t["result"]!.GetValue<string>() == "valid") == ok, $"tcId {t["tcId"]} {t["comment"]}");
                n++;
            }
        }
        Assert.Equal(26, n);
    }

    [Fact]
    public void RFC_10073_composite_known_answer()
    {
        var kat = Load("kat-rfc10073-mldsa44-ed25519.json");
        byte[] B(string k) => Convert.FromBase64String(kat[k]!.GetValue<string>());
        byte[] pk = B("pk"), m = B("m"), ctx = B("ctx"), s = B("s"), sc = B("sWithContext");
        Assert.Equal(1344, pk.Length);
        Assert.Equal(2484, s.Length);
        Assert.True(PqKeys.Verify(PqKeys.Composite, pk, m, s));
        Assert.True(PqKeys.Verify(PqKeys.Composite, pk, m, sc, ctx));
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk, m, sc));
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk, m, s, ctx));
        foreach (var i in new[] { 0, 2419, 2420, 2483 })
        {
            var bad = (byte[])s.Clone();
            bad[i] ^= 1;
            Assert.False(PqKeys.Verify(PqKeys.Composite, pk, m, bad), $"bit flipped at {i}");
        }
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk, m, s[..2420]));
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk, m, s[2420..]));
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk, m, s, new byte[256]));
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk[..1343], m, s));
    }

    [Fact]
    public void Kernel_generated_known_answers()
    {
        var kat = Load("kat-kernel-generated.json");
        var c = kat["composite"]!;
        var cpk = Hex(c["public_key"]!.GetValue<string>());
        var msg = Hex(c["message"]!.GetValue<string>());
        var csig = Hex(c["signature"]!.GetValue<string>());
        Assert.True(PqKeys.Verify(PqKeys.Composite, cpk, msg, csig));
        csig[^1] ^= 1;
        Assert.False(PqKeys.Verify(PqKeys.Composite, cpk, msg, csig));

        var p = kat["mldsa44"]!;
        var pk = Hex(p["public_key"]!.GetValue<string>());
        var pmsg = Hex(p["message"]!.GetValue<string>());
        Assert.True(PqKeys.Verify(PqKeys.MlDsa44, pk, pmsg, Hex(p["signature"]!.GetValue<string>())));
        var ctx = Hex(p["ctx"]!.GetValue<string>());
        var withCtx = Hex(p["ctx_signature"]!.GetValue<string>());
        Assert.True(PqKeys.Verify(PqKeys.MlDsa44, pk, pmsg, withCtx, ctx));
        Assert.False(PqKeys.Verify(PqKeys.MlDsa44, pk, pmsg, withCtx));
        var derived = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, Hex(p["seed"]!.GetValue<string>())).GetPublicKeyEncoded();
        Assert.Equal(pk, derived);
    }

    [Fact]
    public void ACVP_key_generation_agrees()
    {
        var n = 0;
        foreach (var v in Load("kat-acvp-mldsa-keygen.json")["vectors"]!.AsArray())
        {
            if (v!["alg"]!.GetValue<string>() != "ML-DSA-44") continue;
            var derived = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, Hex(v["seed"]!.GetValue<string>())).GetPublicKeyEncoded();
            Assert.Equal(Hex(v["pk"]!.GetValue<string>()), derived);
            n++;
        }
        Assert.True(n > 0);
    }

    [Fact]
    public void The_key_set_keeps_only_usable_public_AKP_keys()
    {
        string P(int n) => TestKey.B64u(new byte[n]);
        JsonElement J(string alg, string kid, string pub, string extra = "") =>
            JsonDocument.Parse($"{{\"kty\":\"AKP\",\"alg\":\"{alg}\",\"kid\":\"{kid}\",\"pub\":\"{pub}\"{extra}}}").RootElement;
        // an all-zero 1312-byte key is the right length but not a valid ML-DSA key; length alone must not be the test
        var real = JsonDocument.Parse(Text("jwks-pq.json")).RootElement.GetProperty("keys");
        Assert.NotNull(PqKeys.FromJwk(real[0]));
        Assert.NotNull(PqKeys.FromJwk(real[1]));
        var pub44 = real[0].GetProperty("pub").GetString()!;
        Assert.Null(PqKeys.FromJwk(J("ML-DSA-44", "leak", pub44, ",\"priv\":\"AA\"")));
        Assert.Null(PqKeys.FromJwk(J("ML-DSA-44", "short", P(100))));
        Assert.Null(PqKeys.FromJwk(J("ML-DSA-44", "swapped", real[1].GetProperty("pub").GetString()!)));
        Assert.Null(PqKeys.FromJwk(J("ML-DSA-65", "big", pub44)));
        Assert.Null(PqKeys.FromJwk(J("ML-DSA-44", "enc", pub44, ",\"use\":\"enc\"")));
        Assert.Null(PqKeys.FromJwk(JsonDocument.Parse("{\"kty\":\"EC\",\"alg\":\"ES256\",\"kid\":\"ec\"}").RootElement));
    }
}
