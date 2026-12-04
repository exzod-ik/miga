using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MIGA_Agent.Services;

internal static class AdminGrantClientTests
{
    private const string Installation = "windows-qa";

    internal static void CheckInvitationEnvelope()
    {
        const string androidJson = """{"host":"vpn.example","port":18443,"installation":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","pin":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","id":"0123456789abcdef0123456789abcdef","token":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expires":1780000000}""";
        static string Wire(string json) => "miga-admin1:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        const string serverKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var binding = new VerifiedVpsManagement("vpn.example", Convert.ToHexString(SHA256.HashData(new byte[32])),
            "ssh.example", 22, "root", pin);
        string receipt = $"installation={serverKey} port=18443 tls_sha256={pin}";
        Check(AdminGrantEndpoint.FromProvisioning(binding, "Verified package\n" + receipt + "\n").Pin == pin,
            "bootstrap did not use the provisioned pin");
        try
        {
            AdminGrantEndpoint.FromProvisioning(binding with { VpnFingerprint = pin }, receipt);
            throw new InvalidOperationException("bootstrap accepted an administration listener for another installation");
        }
        catch (InvalidDataException) { }
        string wire = Wire(androidJson);
        var invitation = AdminGrantInvitation.Parse(wire);
        Check(invitation.Encode() == wire && invitation.Endpoint.Address.Port == 18443,
            "Windows envelope did not match the Android format");
        foreach (string invalid in new[] { wire + "=", Wire(androidJson.Replace("\"port\":18443", "\"port\":18443,\"port\":18443")), "miga2:test" })
        {
            try { AdminGrantInvitation.Parse(invalid); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("invalid invitation envelope was accepted");
        }
    }

    internal static void PrintPublicKey(string path) => Console.WriteLine(AdminDeviceKey.LoadOrCreate(path).PublicKey);

    internal static async Task RunWireAsync(string address, string pin, string ownerActor, string ownerPath)
    {
        var ownerKey = AdminDeviceKey.LoadOrCreate(ownerPath);
        var recipientKey = AdminDeviceKey.LoadOrCreate(ownerPath + ".recipient");
        Check(ownerKey.PublicKey != recipientKey.PublicKey &&
            AdminDeviceKey.LoadOrCreate(ownerPath + ".recipient").PublicKey == recipientKey.PublicKey,
            "recipient key did not persist separately");
        var endpoint = new Uri(address);
        using var owner = new AdminGrantClient(endpoint, pin, Installation, ownerKey);
        using var recipient = new AdminGrantClient(endpoint, pin, Installation, recipientKey);
        using var wrongPin = new AdminGrantClient(endpoint, new string('0', 64), Installation, ownerKey);
        try
        {
            await Call(wrongPin, "grant_list", new { actor = ownerActor });
            throw new Exception("incorrect TLS pin was accepted");
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError == HttpRequestError.SecureConnectionError) { }

        string journal = ownerPath + ".journal";
        byte[] issue = JsonSerializer.SerializeToUtf8Bytes(new { actor = ownerActor });
        var pending = owner.OpenMutation(journal, "invite", "invite_issue", issue);
        JsonElement invitation = await pending.ExecuteAsync();
        string invitationId = Read(invitation, "id"), token = Read(invitation, "token");
        using var freshOwner = new AdminGrantClient(endpoint, pin, Installation, AdminDeviceKey.LoadOrCreate(ownerPath));
        var resumed = freshOwner.OpenMutation(journal, "invite", "invite_issue", issue);
        var repeat = await resumed.ExecuteAsync();
        Check(Read(repeat, "id") == invitationId && Read(repeat, "token") == token, "retry created a second invitation");
        var waiting = await Call(recipient, "invite_submit", new { invitation = invitationId, token, label = "Моё второе устройство" });
        string request = Read(waiting, "id");
        Check(Read(waiting, "state") == "pending", "opening the request granted authority before approval");
        await CheckDenied(() => Call(recipient, "grant_list", new { actor = ownerActor }));
        await CheckDenied(() => Call(recipient, "invite_active", new { actor = ownerActor }));
        var seen = (await Call(owner, "invite_pending", new { actor = ownerActor, invitation = invitationId })).EnumerateArray().Single();
        Check(Read(seen, "device") == recipientKey.PublicKey && Read(seen, "code") == Read(waiting, "code"),
            "confirmation was not tied to the receiving device");
        var approved = await Call(owner, "invite_decide", new { actor = ownerActor, request, device = recipientKey.PublicKey, approve = true });
        string recipientActor = Read(approved, "grant_id");
        Check(Read(await Call(recipient, "invite_status", new { request }), "grant_id") == recipientActor,
            "recipient could not resume the approved grant");
        Check((await Call(recipient, "grant_list", new { actor = recipientActor })).GetArrayLength() == 2,
            "recipient could not list the VPS administrators");
        var cross = await Call(recipient, "invite_issue", new { actor = recipientActor });
        string crossId = Read(cross, "id");
        var thirdKey = AdminDeviceKey.LoadOrCreate(ownerPath + ".third");
        using var third = new AdminGrantClient(endpoint, pin, Installation, thirdKey);
        var crossRequest = await Call(third, "invite_submit", new { invitation = crossId, token = Read(cross, "token"), label = "Ещё одно устройство" });
        var crossListed = (await Call(freshOwner, "invite_active", new { actor = ownerActor })).EnumerateArray()
            .Single(row => Read(row, "id") == crossId);
        Check(crossListed.GetProperty("token").ValueKind == JsonValueKind.Null && crossListed.GetProperty("pending").GetInt32() == 1,
            "owner did not recover the other device’s QR or received its token");
        await Call(freshOwner, "invite_cancel", new { actor = ownerActor, invitation = crossId });
        Check(Read(await Call(third, "invite_status", new { request = Read(crossRequest, "id") }), "state") == "cancelled",
            "cancelling another administrator’s invitation did not close its pending request");
        await Call(recipient, "grant_revoke", new { actor = recipientActor, target = ownerActor });
        await CheckDenied(() => Call(owner, "grant_list", new { actor = ownerActor }));
        await CheckDenied(() => resumed.ExecuteAsync());
        resumed.Complete();
        Check(!Directory.EnumerateFiles(journal, "*.json").Any(), "completed mutation left a live receipt");
        using var restarted = new AdminGrantClient(endpoint, pin, Installation, AdminDeviceKey.LoadOrCreate(ownerPath));
        await CheckDenied(() => Call(restarted, "grant_list", new { actor = ownerActor }));
        Check((await Call(recipient, "grant_list", new { actor = recipientActor })).GetArrayLength() == 1,
            "revoking the issuer changed a different device grant");
        Console.WriteLine("Admin grant HTTPS: certificate pin, proof, idempotent issue, approval, owner revocation and reopen passed");
    }

    private static Task<JsonElement> Call(AdminGrantClient client, string operation, object body, string? id = null) =>
        client.ExecuteAsync(operation, id ?? NewId(), JsonSerializer.SerializeToUtf8Bytes(body));

    private static async Task CheckDenied(Func<Task<JsonElement>> call)
    {
        try { await call(); }
        catch (AdminGrantRefusedException error) when (error.Code == "access_denied") { return; }
        throw new InvalidOperationException("a revoked or unapproved grant reached the operation");
    }

    private static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
    private static string Read(JsonElement value, string field) => value.GetProperty(field).GetString()!;

    private static void Check(bool passed, string message)
    {
        if (!passed) throw new InvalidOperationException(message);
    }
}
