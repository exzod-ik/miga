using System.Text;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
string B(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+','-').Replace('/','_');
string Wrap(string json) => "miga2:" + B(Encoding.UTF8.GetBytes(json));
string key = B(new byte[32]), id = B(new byte[16]);
string json = "{\"v\":2,\"host\":\"vpn.example.com\",\"ports\":[10000,15000],\"server_key\":\"" + key + "\",\"server_secret\":\"" + key + "\",\"client_id\":\"" + id + "\",\"client_secret\":\"" + key + "\"}";
if (args.Length == 2 && args[0] == "--admin-editor-lock")
{
    try { using var editor = new AdminConfigService(args[1]).AcquireEditorLock(); }
    catch (IOException error) when ((error.HResult & 0xffff) == 32) { Environment.ExitCode = 32; }
    return;
}
foreach (var (maximum, allowed) in new[] { ("auto", true), ("2.0", false), ("2.1", true), ("3.0", true), ("unknown", false) })
    if (ProtocolCatalog.Current.AllowsDirectAdministration(maximum) != allowed)
        throw new Exception("Direct administration policy mismatch for " + maximum);
var testVersion = new ServerProtocol("test");
var alternate = new ProtocolCatalog(new ProtocolDescriptor("test:", [testVersion],
    value => new(value[5..], 1234, 1234) { Protocol = testVersion }, [new("test-wire", true)], _ => false));
if (alternate.Parse("test:example.org").Host != "example.org" || alternate.Transport("test-wire")?.CanAdminister("ready", true) != true ||
    alternate.Transport("test-wire")?.CanAdminister("connecting", true) != false ||
    alternate.Transport("test-wire")?.CanAdminister("ready", false) != false ||
    alternate.Transport("test") != null || ProtocolCatalog.Current.Transport("3.0") is not { ReportsStage: true, SupportsAdministration: true } ||
    alternate.Recognizes("miga2:") || ProtocolCatalog.Current.Supports(testVersion) ||
    ProtocolCatalog.Current.Transport("2.0")?.SupportsAdministration != false || ProtocolCatalog.Current.Transport("2.1")?.SupportsAdministration != true)
    throw new Exception("protocol selection");
var parsed = ProtocolInvitation.Parse(Wrap(json));
if (parsed.Host != "vpn.example.com" || parsed.FirstPort != 10000 || parsed.LastPort != 15000) throw new Exception("valid");
int cases = 0;
void Reject(string invitation) { try { ProtocolInvitation.Parse(invitation); } catch (InvalidDataException) { cases++; return; } throw new Exception("accepted invalid"); }
Reject(Wrap(json.Replace("\"v\":2", "\"v\":2,\"v\":2")));
Reject(Wrap(json.Replace("\"v\":2", "\"v\":1")));
Reject(Wrap(json.Replace("[10000,15000]", "[15000,10000]")));
Reject(Wrap(json.Replace("[10000,15000]", "[0,65536]")));
Reject(Wrap(json.Replace("vpn.example.com", "::1")));
Reject(Wrap(json.Replace(id, "AA")));
Reject(Wrap(json.Replace("\"host\":", "\"unknown\":")));
Reject(Wrap(json) + "=");
Reject("miga2:" + new string('a',4096));
Console.WriteLine($"Agent invitation: valid hostname + {cases} rejection cases passed");

var failures = new List<Exception>();
async Task RunSuite(Func<Task> suite)
{
    try { await suite(); }
    catch (Exception error) { failures.Add(error); }
}
await RunSuite(ConfigMigrationTests.RunAsync);
if (args is ["--config-only"])
{
    if (failures.Count > 0) throw new AggregateException(failures);
    return;
}

var certificateBytes = Encoding.UTF8.GetBytes("test certificate");
var fingerprint = B(System.Security.Cryptography.SHA256.HashData(certificateBytes));
if (!MIGA_Agent.Services.DiagnosticAuthorization.MatchesCertificate(certificateBytes, fingerprint) ||
    MIGA_Agent.Services.DiagnosticAuthorization.MatchesCertificate(Encoding.UTF8.GetBytes("another certificate"), fingerprint) ||
    MIGA_Agent.Services.DiagnosticAuthorization.MatchesCertificate(certificateBytes, "invalid!") ||
    MIGA_Agent.Services.DiagnosticAuthorization.MatchesCertificate(certificateBytes, "AA"))
    throw new Exception("diagnostic certificate pin verification");
Console.WriteLine("Diagnostic certificate pin: matching, substitution, malformed and short fingerprint cases passed");

using (var generator = new QRCoder.QRCodeGenerator())
using (var data = generator.CreateQrCode(Wrap(json), QRCoder.QRCodeGenerator.ECCLevel.M))
using (var qr = new QRCoder.PngByteQRCode(data))
{
    var png = qr.GetGraphic(6);
    if (png.Length < 100 || !png.Take(8).SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }))
        throw new Exception("invitation QR PNG generation");
}
Console.WriteLine("Invitation QR: synthetic miga2 payload generates PNG successfully");

await RunSuite(AdminConfigTests.RunAsync);

await RunSuite(() => AdminMigrationAndQrTests.RunAsync(Wrap(json)));
if (failures.Count > 0) throw new AggregateException(failures);
