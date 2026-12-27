using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Omni2FA.Tests.Support;

/// <summary>In-memory ES256 passkey.</summary>
public sealed class SoftwareAuthenticator : IDisposable {
    private const byte UserPresent = 0x01;
    private const byte HasCredential = 0x40;

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly byte[] _credentialId = RandomNumberGenerator.GetBytes(32);
    private readonly string _origin;
    private readonly string _relyingPartyId;

    public SoftwareAuthenticator(string origin = "http://localhost:5173", string relyingPartyId = "localhost") {
        _origin = origin;
        _relyingPartyId = relyingPartyId;
    }

    public uint SignCount { get; set; }

    public string Register(string optionsJson) {
        var clientData = ClientData("webauthn.create", optionsJson);
        var cbor = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cbor.WriteStartMap(3);
        cbor.WriteTextString("fmt");
        cbor.WriteTextString("none");
        cbor.WriteTextString("attStmt");
        cbor.WriteStartMap(0);
        cbor.WriteEndMap();
        cbor.WriteTextString("authData");
        cbor.WriteByteString(AuthenticatorData(isRegistration: true));
        cbor.WriteEndMap();
        return Envelope(new JsonObject {
            ["attestationObject"] = Encode(cbor.Encode()),
            ["clientDataJSON"] = Encode(clientData),
        });
    }

    public string Sign(string optionsJson) {
        SignCount++;
        var clientData = ClientData("webauthn.get", optionsJson);
        var authenticatorData = AuthenticatorData(isRegistration: false);
        var signed = authenticatorData.Concat(SHA256.HashData(clientData)).ToArray();
        return Envelope(new JsonObject {
            ["authenticatorData"] = Encode(authenticatorData),
            ["clientDataJSON"] = Encode(clientData),
            ["signature"] = Encode(_key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)),
        });
    }

    private string Envelope(JsonObject response) {
        return new JsonObject {
            ["id"] = Encode(_credentialId),
            ["rawId"] = Encode(_credentialId),
            ["type"] = "public-key",
            ["clientExtensionResults"] = new JsonObject(),
            ["response"] = response,
        }.ToJsonString();
    }

    private byte[] ClientData(string type, string optionsJson) {
        var challenge = JsonNode.Parse(optionsJson)!["challenge"]!.GetValue<string>();
        return JsonSerializer.SerializeToUtf8Bytes(new { type, challenge, origin = _origin, crossOrigin = false });
    }

    private byte[] AuthenticatorData(bool isRegistration) {
        var data = new List<byte>();
        data.AddRange(SHA256.HashData(Encoding.UTF8.GetBytes(_relyingPartyId)));
        data.Add(isRegistration ? (byte)(UserPresent | HasCredential) : UserPresent);
        var counter = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(counter, SignCount);
        data.AddRange(counter);
        if (isRegistration) {
            data.AddRange(new byte[16]);
            data.AddRange(new byte[] { 0, (byte)_credentialId.Length });
            data.AddRange(_credentialId);
            data.AddRange(PublicKey());
        }
        return data.ToArray();
    }

    private byte[] PublicKey() {
        var point = _key.ExportParameters(false).Q;
        var cbor = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cbor.WriteStartMap(5);
        cbor.WriteInt32(1);
        cbor.WriteInt32(2);
        cbor.WriteInt32(3);
        cbor.WriteInt32(-7);
        cbor.WriteInt32(-1);
        cbor.WriteInt32(1);
        cbor.WriteInt32(-2);
        cbor.WriteByteString(point.X!);
        cbor.WriteInt32(-3);
        cbor.WriteByteString(point.Y!);
        cbor.WriteEndMap();
        return cbor.Encode();
    }

    private static string Encode(byte[] bytes) {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public void Dispose() => _key.Dispose();
}
