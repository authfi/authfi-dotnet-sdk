using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace AuthFI.Tests;

/// <summary>ML-DSA-87 agent tokens: accepted only behind the opt-in, by the key's algorithm, from the PQ key set alone.</summary>
public class Mldsa87Tests
{
    private const string Issuer = "https://vectors.authfi.test";

    private static string Text(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", name));
    private static JsonNode Load(string name) => JsonNode.Parse(Text(name))!;
    private static byte[] Unb64(string s) => Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/').PadRight((s.Length + 3) / 4 * 4, '='));
    private static byte[] Hex(string s) => Convert.FromHexString(s);
    private static JsonNode Vectors() => Load("mldsa87.json");
    private static string Tok(string name) =>
        Vectors()["tokens"]!.AsArray().Single(t => t!["name"]!.GetValue<string>() == name)!["token"]!.GetValue<string>();

    public static IEnumerable<object[]> Names() =>
        Vectors()["tokens"]!.AsArray().Select(t => new object[] { t!["name"]!.GetValue<string>() });

    private sealed class Served
    {
        public bool Include87 = true;
        public JsonArray? ExtraClassical;
        public StubHandler Handler { get; }

        public Served()
        {
            Handler = new StubHandler(r =>
            {
                var path = r.RequestUri!.AbsolutePath;
                if (path == "/.well-known/oauth-authorization-server")
                    return Ok(new JsonObject { ["issuer"] = Issuer, ["jwks_uri"] = Issuer + "/.well-known/jwks.json" }.ToJsonString());
                if (path == "/.well-known/jwks.json")
                {
                    var set = JsonNode.Parse(Text("jwks-classical.json"))!;
                    if (ExtraClassical is not null)
                        foreach (var k in ExtraClassical) set["keys"]!.AsArray().Add(JsonNode.Parse(k!.ToJsonString()));
                    return Ok(set.ToJsonString());
                }
                if (path == "/.well-known/jwks-pq.json")
                {
                    var set = JsonNode.Parse(Text("jwks-pq.json"))!;
                    if (Include87) set["keys"]!.AsArray().Add(JsonNode.Parse(Vectors()["jwk"]!.ToJsonString()));
                    return Ok(set.ToJsonString());
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
        }

        private static HttpResponseMessage Ok(string body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

        public AuthFIVerifier Verifier(bool optIn, params string[] algorithms)
        {
            var o = new AuthFIVerifierOptions
            {
                Issuer = Issuer,
                HttpClient = new HttpClient(Handler),
                TimeProvider = new FakeClock(),
                UnknownKidRefetchInterval = TimeSpan.Zero,
                AcceptMlDsa87AgentTokens = optIn,
            };
            o.Audiences.Add("vectors-api");
            if (algorithms.Length > 0) o.Algorithms = algorithms;
            return new AuthFIVerifier(o);
        }
    }

    private static readonly Dictionary<string, (string Code, int Status)> Expected = new()
    {
        ["mldsa87_tampered_payload"] = ("token_signature_invalid", 401),
        ["mldsa87_tampered_signature"] = ("token_signature_invalid", 401),
        ["mldsa87_signature_one_short"] = ("token_signature_invalid", 401),
        ["mldsa87_signature_one_long"] = ("token_signature_invalid", 401),
        ["mldsa87_signature_empty_context_required"] = ("token_signature_invalid", 401),
        ["mldsa44_header_with_87_signature_on_87_key"] = ("token_key_unknown", 401),
        ["mldsa87_header_names_44_key"] = ("token_key_unknown", 401),
        ["mldsa87_header_names_composite_key"] = ("token_key_unknown", 401),
        ["mldsa87_header_names_classical_kid"] = ("token_key_unknown", 401),
        ["mldsa87_unknown_kid"] = ("token_key_unknown", 401),
        ["mldsa87_no_kid"] = ("token_key_unknown", 401),
        ["mldsa87_expired"] = ("token_expired", 401),
    };

    [Fact]
    public void With_the_opt_in_a_valid_ML_DSA_87_token_is_accepted()
    {
        var c = new Served().Verifier(true).Verify(Tok("mldsa87_valid"));
        Assert.Equal("user-1", c.Sub);
    }

    [Fact]
    public async Task The_async_path_accepts_it_too()
    {
        Assert.Equal("user-1", (await new Served().Verifier(true).VerifyAsync(Tok("mldsa87_valid"))).Sub);
        await Assert.ThrowsAsync<AuthFIException>(() => new Served().Verifier(true).VerifyAsync(Tok("mldsa87_tampered_signature")));
    }

    [Fact]
    public void Every_vector_is_refused_with_its_code()
    {
        Assert.Equal(Expected.Count + 1, Vectors()["tokens"]!.AsArray().Count);
        foreach (var (name, want) in Expected)
        {
            var e = Assert.Throws<AuthFIException>(() => new Served().Verifier(true, "ES256", "ML-DSA-44", "ML-DSA-44-Ed25519", "ML-DSA-87").Verify(Tok(name)));
            Assert.Equal(want, (e.Code, e.Status));
        }
    }

    [Fact]
    public void Without_the_opt_in_nothing_changes_the_algorithm_is_refused_before_any_key_is_fetched()
    {
        foreach (var v in new[] { new Served(), new Served() })
        {
            var verifier = v.Verifier(false);
            var e = Assert.Throws<AuthFIException>(() => verifier.Verify(Tok("mldsa87_valid")));
            Assert.Equal(("token_signature_invalid", 401), (e.Code, e.Status));
            Assert.Empty(v.Handler.Requests);
        }
        var pinned = new Served();
        Assert.Throws<AuthFIException>(() => pinned.Verifier(false, "ES256", "ML-DSA-44", "ML-DSA-44-Ed25519").Verify(Tok("mldsa87_valid")));
        Assert.Empty(pinned.Handler.Requests);
    }

    [Fact]
    public void A_pinned_list_that_does_not_name_ML_DSA_87_still_refuses_it_with_the_opt_in_on()
    {
        var s = new Served();
        var e = Assert.Throws<AuthFIException>(() => s.Verifier(true, "ES256").Verify(Tok("mldsa87_valid")));
        Assert.Equal(("token_signature_invalid", 401), (e.Code, e.Status));
        Assert.Empty(s.Handler.Requests);
        Assert.Equal("user-1", new Served().Verifier(true).Verify(Tok("mldsa87_valid")).Sub);
        Assert.Equal("user-1", new Served().Verifier(true, "ML-DSA-87").Verify(Tok("mldsa87_valid")).Sub);
    }

    [Fact]
    public void Without_the_opt_in_naming_the_algorithm_is_a_configuration_error()
    {
        Assert.Throws<AuthFIConfigurationException>(() => new Served().Verifier(false, "ML-DSA-87"));
        Assert.Throws<AuthFIConfigurationException>(() => new Served().Verifier(false, "ES256", "ML-DSA-87"));
        new Served().Verifier(true, "ES256", "ML-DSA-87");
        Assert.Throws<AuthFIConfigurationException>(() => new Served().Verifier(true, "ES256", "ML-DSA-65"));
    }

    [Fact]
    public void The_opt_in_leaves_the_other_algorithms_as_they_were()
    {
        var v = new Served().Verifier(true);
        Assert.Equal("user-1", v.Verify(Load("tokens.json")["tokens"]!.AsArray().Single(t => t!["name"]!.GetValue<string>() == "es256_valid")!["token"]!.GetValue<string>()).Sub);
        var pq = Load("tokens.json")["tokens"]!.AsArray();
        // ML-DSA-44 and the composite still need to be named, as before
        foreach (var n in new[] { "mldsa44_valid", "composite_valid" })
            Assert.Equal("token_signature_invalid",
                Assert.Throws<AuthFIException>(() => v.Verify(pq.Single(t => t!["name"]!.GetValue<string>() == n)!["token"]!.GetValue<string>())).Code);
        var all = new Served().Verifier(true, "ML-DSA-44", "ML-DSA-44-Ed25519", "ML-DSA-87");
        Assert.Equal("user-1", all.Verify(pq.Single(t => t!["name"]!.GetValue<string>() == "mldsa44_valid")!["token"]!.GetValue<string>()).Sub);
        Assert.Equal("user-1", all.Verify(pq.Single(t => t!["name"]!.GetValue<string>() == "composite_valid")!["token"]!.GetValue<string>()).Sub);
        Assert.Equal("user-1", all.Verify(Tok("mldsa87_valid")).Sub);
    }

    [Fact]
    public void An_ML_DSA_87_token_without_its_key_in_the_PQ_set_is_refused_with_no_fallback()
    {
        var jwk = JsonNode.Parse(Load("jwks-classical.json")["keys"]![0]!.ToJsonString())!;
        jwk["kid"] = "pq-87"; // a classical key under the same kid
        var s = new Served { Include87 = false, ExtraClassical = new JsonArray(jwk) };
        var e = Assert.Throws<AuthFIException>(() => s.Verifier(true).Verify(Tok("mldsa87_valid")));
        Assert.Equal(("token_key_unknown", 401), (e.Code, e.Status));
        Assert.DoesNotContain("/.well-known/jwks.json", s.Handler.Requests);
    }

    [Fact]
    public void An_ML_DSA_87_token_reads_only_the_PQ_key_set()
    {
        var s = new Served();
        s.Verifier(true).Verify(Tok("mldsa87_valid"));
        Assert.DoesNotContain("/.well-known/jwks.json", s.Handler.Requests);
        Assert.Contains("/.well-known/jwks-pq.json", s.Handler.Requests);
    }

    [Fact]
    public void The_token_stays_under_the_16_KiB_cap_and_the_cap_still_holds()
    {
        var t = Tok("mldsa87_valid");
        Assert.InRange(t.Length, 6170, AuthFIVerifier.MaxTokenChars);
        var e = Assert.Throws<AuthFIException>(() => new Served().Verifier(true).Verify(t + new string('A', AuthFIVerifier.MaxTokenChars)));
        Assert.Equal("token_malformed", e.Code);
    }

    private static JsonElement Jwk(string alg, string kid, string pub, string extra = "") =>
        JsonDocument.Parse($"{{\"kty\":\"AKP\",\"alg\":\"{alg}\",\"kid\":\"{kid}\",\"pub\":\"{pub}\"{extra}}}").RootElement;

    [Fact]
    public void The_key_set_parses_an_ML_DSA_87_key_only_with_the_opt_in_and_only_when_well_formed()
    {
        var pub = Vectors()["jwk"]!["pub"]!.GetValue<string>();
        Assert.Equal(2592, Unb64(pub).Length);
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub)));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub), false));
        var key = PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub), true);
        Assert.NotNull(key);
        Assert.Equal(new[] { "ML-DSA-87" }, key!.Algorithms.ToArray());

        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub, ",\"priv\":\"AA\""), true));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub, ",\"seed\":\"AA\""), true));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub, ",\"use\":\"enc\""), true));
        Assert.NotNull(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub, ",\"use\":\"sig\""), true));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "", pub), true));
        Assert.Null(PqKeys.FromJwk(JsonDocument.Parse($"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-87\",\"pub\":\"{pub}\"}}").RootElement, true));
        Assert.Null(PqKeys.FromJwk(JsonDocument.Parse($"{{\"kty\":\"EC\",\"alg\":\"ML-DSA-87\",\"kid\":\"k\",\"pub\":\"{pub}\"}}").RootElement, true));
        var raw = Unb64(pub);
        string B(byte[] b) => TestKey.B64u(b);
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", B(raw[..2591])), true));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", B(raw.Concat(new byte[] { 0 }).ToArray())), true));
        // a key of another algorithm's length can not be labelled ML-DSA-87, and the reverse
        var pub44 = Load("jwks-pq.json")["keys"]![0]!["pub"]!.GetValue<string>();
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-87", "k", pub44), true));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-44", "k", pub), true));
        Assert.Null(PqKeys.FromJwk(Jwk("ML-DSA-44-Ed25519", "k", pub), true));
    }

    [Fact]
    public void Known_answers_pure_ML_DSA_87_with_the_empty_context()
    {
        var kat = Vectors()["kat"]!;
        var pk = Hex(kat["public_key"]!.GetValue<string>());
        var msg = Hex(kat["message"]!.GetValue<string>());
        var sig = Hex(kat["signature"]!.GetValue<string>());
        Assert.Equal(2592, pk.Length);
        Assert.Equal(4627, sig.Length);
        Assert.Equal(pk, MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, Hex(kat["seed"]!.GetValue<string>())).GetPublicKeyEncoded());
        Assert.True(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, sig));
        var ctx = Hex(kat["ctx"]!.GetValue<string>());
        var ctxSig = Hex(kat["ctx_signature"]!.GetValue<string>());
        Assert.True(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, ctxSig, ctx));
        Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, ctxSig));
        Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, sig, ctx));
        foreach (var i in new[] { 0, 1000, 4626 })
        {
            var bad = (byte[])sig.Clone();
            bad[i] ^= 1;
            Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, bad), $"bit {i}");
        }
        Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, sig[..4626]));
        Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk, msg, sig.Concat(new byte[] { 0 }).ToArray()));
        Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk[..2591], msg, sig));
        Assert.False(PqKeys.Verify(PqKeys.MlDsa44, pk, msg, sig));
        Assert.False(PqKeys.Verify(PqKeys.Composite, pk, msg, sig));
        var other = (byte[])msg.Clone();
        other[0] ^= 1;
        Assert.False(PqKeys.Verify(PqKeys.MlDsa87, pk, other, sig));
    }
}
