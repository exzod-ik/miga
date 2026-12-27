using System.IO;
using System.Text.Json;
using MIGA_Agent.Services;

internal static class UpdateTests
{
    internal static void Run()
    {
        var current = new Version(1, 4, 9);
        var item = new ClientRelease("1.4.10", "https://example.org/MIGA-Setup.exe", 1024, new string('A', 64), "Release");
        ClientRelease? Parse(ClientRelease? update) =>
            ClientRelease.Parse(JsonSerializer.Serialize(new { update }, JsonSerializerOptions.Web), current);
        if (Parse(item) != item || Parse(null) != null || Parse(item with { Version = "1.4.9" }) != null ||
            Parse(item with { Version = "1.3.99" }) != null) throw new Exception("Incorrect update ordering");
        if (Parse(item with { Url = "https://example.org/setup.msi" }) != null ||
            Parse(item with { Url = "https://example.org/setup.EXE?download=1" }) == null)
            throw new Exception("Incorrect setup format");
        foreach (var bad in new[] {
            item with { Version = "1.4.10-qa" }, item with { Url = "https://example.org/setup.zip?name=a.exe" }, item with { Size = 0 }, item with { Size = 536870913 },
            item with { Url = "http://example.org/a" }, item with { Url = "https://user@example.org/a" },
            item with { Sha256 = new string('z',64) }, item with { Version = "1.4.10.0" }
        })
        {
            try { Parse(bad); throw new Exception("Invalid update accepted"); } catch (InvalidDataException) { }
        }
        var now = DateTime.UtcNow;
        if (ClientUpdates.Due(now.AddHours(-23),now) || !ClientUpdates.Due(now.AddDays(-1),now) ||
            !ClientUpdates.Due(now.AddMinutes(1),now)) throw new Exception("Incorrect check interval");
        Console.WriteLine("Client updates passed");
    }
}
