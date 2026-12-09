using System.IO;
using MIGA_Agent.Services;

public static class AdminMigrationAndQrTests
{
    public static async Task RunAsync(string syntheticInvitation)
    {
        string root = Path.Combine(AppContext.BaseDirectory, "admin-import-fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string legacy = Path.Combine(root, "legacy.json"), config = Path.Combine(root, "admin.json");
            string legacyJson = "{\"protocol\":2,\"servers\":[{\"server_ip\":\"vpn.example.com\",\"connection_name\":\"VPS\",\"server_ssh_user\":\"operator\",\"server_ssh_password\":\"DO-NOT-PERSIST\",\"profile_id\":\"profile\",\"redirect_processes\":[\"browser.exe\"]}]}";
            await File.WriteAllTextAsync(legacy, legacyJson);
            var service = new AdminConfigService(config);
            var entries = await service.LoadAsync(legacy);
            if (entries.Count != 1 || entries[0] != new ManagedServerEntry("VPS", "vpn.example.com", "operator")) throw new Exception("admin migration");
            if (await File.ReadAllTextAsync(legacy) != legacyJson) throw new Exception("legacy modified");
            if (File.Exists(config)) throw new Exception("loading the SSH list saved it");
            await service.SaveAsync(entries);
            string saved = await File.ReadAllTextAsync(config);
            if (saved.Contains("DO-NOT-PERSIST") || saved.Contains("profile_id") || saved.Contains("browser.exe")) throw new Exception("client secrets/rules persisted in admin");
            await File.WriteAllTextAsync(legacy, "malformed");
            if ((await service.LoadAsync(legacy)).Count != 1) throw new Exception("migration repeated");
            await service.SaveAsync([]);
            if ((await service.LoadAsync(legacy)).Count != 0) throw new Exception("empty list not preserved");
            await File.WriteAllTextAsync(config, "[null]");
            try { await service.LoadAsync(); throw new Exception("null accepted"); } catch (InvalidDataException) { }
            if (await File.ReadAllTextAsync(config) != "[null]") throw new Exception("corrupt admin overwritten");
            Console.WriteLine("Admin migration: independent list, one-time import, no password/profile/rules, corrupt preservation passed");

            using var generator = new QRCoder.QRCodeGenerator();
            using var data = generator.CreateQrCode(syntheticInvitation, QRCoder.QRCodeGenerator.ECCLevel.M);
            using var qr = new QRCoder.PngByteQRCode(data);
            string image = Path.Combine(root, "invitation.png");
            await File.WriteAllBytesAsync(image, qr.GetGraphic(6));
            if (InvitationQrReader.Read(image) != syntheticInvitation) throw new Exception("QR roundtrip");
            Console.WriteLine("QR image: full synthetic invitation encode/decode roundtrip passed");
        }
        finally { Directory.Delete(root, true); }
    }
}
