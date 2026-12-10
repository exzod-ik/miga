using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace MIGA_Agent.Services;

internal static class ClientFileActivation
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private static readonly string PipeName = GetPipeName();

    private static string GetPipeName()
    {
        using var process = Process.GetCurrentProcess();
        using var identity = WindowsIdentity.GetCurrent();
        return $"MigaClientActivation-v3-{process.SessionId}-{identity.User?.Value}";
    }

    internal static async Task<string> ReadFileAsync(string path)
    {
        if (!string.Equals(Path.GetExtension(path), ".miga", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Выберите файл .miga.");
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        if (file.Length is <= 0 or > UserPackageCodec.MaxBytes) throw new InvalidDataException("Размер файла должен быть от 1 байта до 1 МиБ.");
        var buffer = new byte[(int)file.Length];
        await file.ReadExactlyAsync(buffer);
        return DecodePayload(buffer);
    }

    internal static async Task<string> ReadSelectedFileAsync(string path)
    {
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        if (file.Length is <= 0 or > InvitationQrReader.MaxImageBytes)
            throw new InvalidDataException("Выберите непустой файл данных MIGA или изображение размером до 16 МиБ.");
        byte[] bytes = new byte[(int)file.Length];
        await file.ReadExactlyAsync(bytes);
        if (IsQrImage(bytes))
        {
            using var image = new MemoryStream(bytes, writable: false);
            return MigaIncomingData.ValidateQr(InvitationQrReader.ReadText(image));
        }
        return DecodePayload(bytes);
    }

    private static bool IsQrImage(ReadOnlySpan<byte> bytes) =>
        bytes.StartsWith(new byte[] { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a }) ||
        bytes.StartsWith(new byte[] { 0xff, 0xd8, 0xff }) || bytes.StartsWith("BM"u8);

    private static string DecodePayload(byte[] bytes)
    {
        if (bytes.Length is <= 0 or > UserPackageCodec.MaxBytes)
            throw new InvalidDataException("Размер данных должен быть от 1 байта до 1 МиБ.");
        try
        {
            string payload = MigaIncomingData.Normalize(UserPackageCodec.Utf8.GetString(bytes));
            MigaIncomingData.Decode(payload);
            return payload;
        }
        catch (System.Text.DecoderFallbackException)
        {
            throw new InvalidDataException("Данные MIGA должны быть в кодировке UTF-8.");
        }
    }

    internal static async Task ForwardAsync(string payload, string? pipeName = null)
    {
        byte[] bytes = UserPackageCodec.Utf8.GetBytes(payload);
        DecodePayload(bytes);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var pipe = new NamedPipeClientStream(".", pipeName ?? PipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Anonymous);
        await pipe.ConnectAsync(timeout.Token);
        VerifyActivationPeer(pipe.SafePipeHandle, server: true);
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        await pipe.WriteAsync(header, timeout.Token);
        await pipe.WriteAsync(bytes, timeout.Token);
        var ack = new byte[1];
        await pipe.ReadExactlyAsync(ack, timeout.Token);
        if (ack[0] != 1) throw new IOException("Открытое окно MIGA не подтвердило получение.");
    }

    internal static async Task ListenAsync(Func<string, Task> open, CancellationToken stopping, string? pipeName = null)
    {
        while (!stopping.IsCancellationRequested)
        {
            string? payload = null;
            try
            {
                using var pipe = new NamedPipeServerStream(pipeName ?? PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(stopping);
                VerifyActivationPeer(pipe.SafePipeHandle, server: false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                byte[] header = new byte[4];
                await pipe.ReadExactlyAsync(header, timeout.Token);
                int length = BinaryPrimitives.ReadInt32LittleEndian(header);
                if (length is <= 0 or > UserPackageCodec.MaxBytes) throw new InvalidDataException();
                byte[] bytes = new byte[length];
                await pipe.ReadExactlyAsync(bytes, timeout.Token);
                string decoded = DecodePayload(bytes);
                await pipe.WriteAsync(new byte[] { 1 }, timeout.Token);
                payload = decoded;
            }
            catch (OperationCanceledException) when (stopping.IsCancellationRequested) { break; }
            catch (Exception error) when (error is IOException or InvalidDataException or OperationCanceledException)
            {
                await Task.Delay(200);
            }

            if (payload != null && !stopping.IsCancellationRequested)
                await open(payload);
        }
    }

    private static void VerifyActivationPeer(SafePipeHandle pipe, bool server)
    {
        uint peer;
        bool verified = server ? GetNamedPipeServerProcessId(pipe, out peer) : GetNamedPipeClientProcessId(pipe, out peer);
        if (!verified) throw new IOException("Не удалось проверить процесс MIGA.");
        VerifyPeer(peer, Environment.ProcessPath ?? throw new IOException("Не удалось найти MIGA."));
    }

    private static void VerifyPeer(uint processId, string executable)
    {
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        using var current = Process.GetCurrentProcess();
        var image = new StringBuilder(32768);
        int length = image.Capacity;
        if (process.IsInvalid || !ProcessIdToSessionId(processId, out uint sessionId) || sessionId != current.SessionId ||
            !QueryFullProcessImageName(process, 0, image, ref length) ||
            !string.Equals(Path.GetFullPath(image.ToString()), Path.GetFullPath(executable), StringComparison.OrdinalIgnoreCase))
            throw new IOException("Процесс MIGA не прошёл проверку.");
        if (!OpenProcessToken(process, TokenQuery, out var token)) throw new IOException("Не удалось проверить владельца приложения.");
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        using (var own = WindowsIdentity.GetCurrent())
            if (identity.User is not { } peer || own.User is not { } currentUser || !peer.Equals(currentUser))
                throw new IOException("Приложение запущено другим пользователем.");
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder executable, ref int length);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
}
