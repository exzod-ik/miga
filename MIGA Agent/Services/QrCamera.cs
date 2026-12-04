using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace MIGA_Agent.Services;

internal static class QrCamera
{
    internal static async Task<string> ScanAsync(Action<BitmapSource> preview, CancellationToken cancellationToken)
    {
        string executable = Path.Combine(AppContext.BaseDirectory, "miga_client.exe");
        if (!File.Exists(executable)) throw new IOException("Модуль камеры MIGA недоступен.");
        var start = new ProcessStartInfo(executable, "--qr-camera")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
        };
        using var process = Process.Start(start) ?? throw new IOException("Не удалось открыть камеру.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        byte[] header = new byte[8];
        try
        {
            var stream = process.StandardOutput.BaseStream;
            while (await stream.ReadAsync(header.AsMemory(0, 1), timeout.Token) != 0)
            {
                await stream.ReadExactlyAsync(header.AsMemory(1), timeout.Token);
                int width = BinaryPrimitives.ReadInt32LittleEndian(header);
                int height = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4));
                if (width is < 1 or > 3840 || height is < 1 or > 2160)
                    throw new InvalidDataException("Камера вернула неверный кадр.");
                byte[] pixels = new byte[width * height];
                await stream.ReadExactlyAsync(pixels, timeout.Token);
                preview(BitmapSource.Create(width, height, 96, 96, PixelFormats.Gray8, null, pixels, width));
                string? value = await Task.Run(() => InvitationQrReader.ReadFrame(pixels, width, height), timeout.Token);
                if (value != null)
                {
                    try { return MigaIncomingData.ValidateQr(value); }
                    catch (InvalidDataException) { /* Other QR codes may be in view. */ }
                }
            }
            await process.WaitForExitAsync(timeout.Token);
            throw new IOException(process.ExitCode == 2 ? "Камера не найдена. Выберите изображение QR-кода."
                : "Не удалось получить кадр камеры. Проверьте доступ Windows к камере или выберите изображение.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IOException("Камера не прочитала приглашение за 45 секунд. Повторите попытку или выберите изображение.");
        }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) when (process.HasExited) { }
            }
        }
    }
}
