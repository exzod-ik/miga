using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal sealed class SshPasswordStore(string directory, Func<string, int, string, bool> verifyPin)
{
    private static readonly byte[] Purpose = Encoding.UTF8.GetBytes("MIGA SSH password v1");

    internal sealed record Credential(string Host, int Port, string User, string Fingerprint, string Password);

    private string PathFor(Guid id) => Path.Combine(directory, id.ToString("N") + ".bin");

    internal bool Matches(Credential credential, string host, int port, string user) =>
        credential is { Fingerprint.Length: 64, Password.Length: > 0 } &&
        credential.Host == host && credential.Port == port && credential.User == user &&
        verifyPin(host, port, credential.Fingerprint);

    internal Credential? Read(Guid? id, string host, int port, string user)
    {
        if (id is not { } key) return null;
        try
        {
            var plaintext = ProtectedData.Unprotect(File.ReadAllBytes(PathFor(key)), Purpose, DataProtectionScope.CurrentUser);
            try
            {
                var credential = JsonSerializer.Deserialize<Credential>(plaintext);
                return credential != null && Matches(credential, host, port, user) ? credential : null;
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return null;
        }
    }

    internal void Save(Guid id, Credential credential)
    {
        if (!verifyPin(credential.Host, credential.Port, credential.Fingerprint))
            throw new CryptographicException("SSH host key no longer matches the pin.");
        Directory.CreateDirectory(directory);
        string path = PathFor(id);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(credential);
        try
        {
            var encrypted = ProtectedData.Protect(plaintext, Purpose, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(temporary, encrypted);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            File.Delete(temporary);
        }
    }

    internal void Remove(Guid id)
    {
        try { File.Delete(PathFor(id)); }
        catch (DirectoryNotFoundException) { }
    }
}
