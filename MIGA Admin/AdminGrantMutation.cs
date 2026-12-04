using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal sealed class AdminGrantMutation
{
    private sealed record Receipt(string RequestId, string BodyHash);

    private readonly string path;
    private readonly Receipt receipt;
    private readonly AdminGrantClient client;
    private readonly string operation;
    private readonly byte[] payload;

    private AdminGrantMutation(string path, Receipt receipt, AdminGrantClient client, string operation, byte[] payload)
    {
        this.path = path;
        this.receipt = receipt;
        this.client = client;
        this.operation = operation;
        this.payload = payload;
    }

    internal static AdminGrantMutation Open(string directory, string scope, string slot, AdminGrantClient client,
        string operation, ReadOnlyMemory<byte> body)
    {
        var payload = body.ToArray();
        string hash = Convert.ToHexString(SHA256.HashData(payload));
        string journalKey = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            new[] { scope, operation, slot })));
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, journalKey + ".json");
        using var editor = Acquire(path);
        var receipt = Read(path);
        if (receipt is null)
        {
            receipt = new Receipt(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), hash);
            string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    JsonSerializer.Serialize(stream, receipt);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(temporary, path);
            }
            finally { File.Delete(temporary); }
        }
        if (receipt.BodyHash != hash)
            throw new InvalidOperationException("Сначала выясните результат предыдущей операции управления MIGA.");
        return new AdminGrantMutation(path, receipt, client, operation, payload);
    }

    internal Task<JsonElement> ExecuteAsync(CancellationToken cancellationToken = default) =>
        client.ExecuteAsync(operation, receipt.RequestId, payload, cancellationToken);

    // Clear only after the result needed by the caller is available locally.
    internal void Complete()
    {
        using var editor = Acquire(path);
        if (Read(path) == receipt) File.Delete(path);
    }

    private static FileStream Acquire(string path) => new(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    private static Receipt? Read(string path)
    {
        FileStream stream;
        try { stream = File.OpenRead(path); }
        catch (FileNotFoundException) { return null; }
        using (stream)
        {
            if (stream.Length is <= 0 or > 512) throw new InvalidDataException("Повреждён журнал управления MIGA.");
            var value = JsonSerializer.Deserialize<Receipt>(stream);
            if (value is not { RequestId.Length: 32, BodyHash.Length: 64 } ||
                !value.RequestId.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') || !value.BodyHash.All(char.IsAsciiHexDigit))
                throw new InvalidDataException("Повреждён журнал управления MIGA.");
            return value;
        }
    }
}
