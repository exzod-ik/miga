using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using MIGA_Agent.Models;
using ZXing;
using ZXing.Common;

namespace MIGA_Agent.Services;

public static class InvitationQrReader
{
    public static string Read(string file)
    {
        string invitation = ReadText(file);
        ProtocolV2Invitation.Parse(invitation);
        return invitation;
    }

    internal static string ReadText(string file)
    {
        using var stream = File.OpenRead(file);
        return ReadText(stream);
    }

    internal const int MaxImageBytes = 16 * 1024 * 1024;

    internal static string ReadText(Stream stream)
    {
        if (stream.Length > MaxImageBytes) throw new InvalidDataException("Изображение слишком большое.");
        var decoder = BitmapDecoder.Create(stream, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
        var frame = decoder.Frames[0];
        if (frame.PixelWidth <= 0 || frame.PixelHeight <= 0 || (long)frame.PixelWidth * frame.PixelHeight > 16000000)
            throw new InvalidDataException("Изображение слишком большое.");
        var bitmap = new FormatConvertedBitmap(frame, PixelFormats.Bgr24, null, 0);
        int stride = checked(bitmap.PixelWidth * 3);
        var pixels = new byte[checked(stride * bitmap.PixelHeight)];
        bitmap.CopyPixels(pixels, stride, 0);
        var luminance = new RGBLuminanceSource(pixels, bitmap.PixelWidth, bitmap.PixelHeight, RGBLuminanceSource.BitmapFormat.BGR24);
        return Decode(luminance, tryHarder: true) ?? throw new InvalidDataException("QR-код не найден.");
    }

    internal static string? ReadFrame(byte[] pixels, int width, int height) =>
        Decode(new RGBLuminanceSource(pixels, width, height, RGBLuminanceSource.BitmapFormat.Gray8), tryHarder: false);

    private static string? Decode(LuminanceSource image, bool tryHarder)
    {
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions { TryHarder = tryHarder, PossibleFormats = [BarcodeFormat.QR_CODE] }
        };
        return reader.Decode(image)?.Text?.Trim();
    }
}
