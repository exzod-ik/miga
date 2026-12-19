using System.IO;

namespace MIGA_Agent.Services;

internal static class ClientLog
{
    internal static void Copy(string source, string destination)
    {
        destination = Path.GetFullPath(destination);
        if (string.Equals(Path.GetFullPath(source), destination, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Выберите другой файл. Нельзя заменить исходный журнал его копией.");

        using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var remaining = input.Length;
        var temporary = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName());
        var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            using (output)
            {
                var buffer = new byte[65536];
                while (remaining > 0)
                {
                    int count = (int)Math.Min(buffer.Length, remaining);
                    input.ReadExactly(buffer, 0, count);
                    output.Write(buffer, 0, count);
                    remaining -= count;
                }
            }
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }
}
