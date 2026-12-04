using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;
using MIGA_Agent.Views.Dialogs;
using QRCoder;

internal static class MigaIncomingDataTests
{
    internal static async Task RunAsync(string dir)
    {
        var endpoint = new AdminGrantEndpoint("example.invalid", 18443, new string('A', 43), new string('a', 64));
        string admin = new AdminGrantInvitation(endpoint, new string('a', 32), new string('A', 43), 2000000000).Encode();
        const string key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string id = "AAAAAAAAAAAAAAAAAAAAAA";
        string vpnJson = $$"""{"v":2,"host":"8.8.8.8","ports":[12000,12005],"server_key":"{{key}}","server_secret":"{{key}}","client_id":"{{id}}","client_secret":"{{key}}"}""";
        string vpn = "miga2:" + Convert.ToBase64String(UserPackageCodec.Utf8.GetBytes(vpnJson)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string settings = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "user-package-v1.json"));
        var config = new ClientConfigService(Path.Combine(dir, "incoming-data-client.json"));
        var adminConfig = new AdminConfigService(Path.Combine(dir, "incoming-data-admin.json"));
        var dialogs = DispatchProxy.Create<IDialogService, MockDialogs>();
        var model = new MainViewModel(new Offline(), config, dialogs);
        await model.Initialization;

        var window = new MainWindow(model, new NotificationCenter(), dialogs, adminConfig);
        window.Show();
        try
        {
            async Task VerifyPreviewAsync(string value, string expectedTitle)
            {
                Exception? failure = null;
                _ = window.Dispatcher.InvokeAsync(async () =>
                {
                    Window? preview = null;
                    try
                    {
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        while (preview == null && DateTime.UtcNow < deadline)
                        {
                            preview = window.OwnedWindows.Cast<Window>().FirstOrDefault(child => child.IsVisible);
                            if (preview == null) await Task.Delay(10);
                        }
                        Check(preview?.Title == expectedTitle, "wrong preview for incoming MIGA data");
                        if (expectedTitle == "Административное приглашение MIGA")
                        {
                            Check(Elements(preview!).OfType<Button>().Any(item => Equals(item.Content, "Отправить запрос")) &&
                                Elements(preview!).OfType<TextBlock>().Any(item => item.Text == "example.invalid:18443"),
                                "administrative preview omitted the target or explicit submit");
                        }
                    }
                    catch (Exception error) { failure = error; }
                    finally { preview?.Close(); }
                }, DispatcherPriority.Background);
                Check(!await window.OpenUserPackageAsync(value), "closing a preview applied incoming data");
                if (failure != null) throw failure;
            }

            foreach (var (name, value, title) in new[]
            {
                ("settings", settings, "Импорт .miga"), ("vpn", vpn, "Импорт .miga"),
                ("administration", admin, "Административное приглашение MIGA")
            })
            {
                string path = Path.Combine(dir, name + ".miga");
                await File.WriteAllTextAsync(path, value);
                await VerifyPreviewAsync(await ClientFileActivation.ReadFileAsync(path), title);
            }

            foreach (var (name, value, title) in new[]
            {
                ("vpn", vpn, "Импорт .miga"), ("administration", admin, "Административное приглашение MIGA")
            })
            {
                string path = Path.Combine(dir, name + ".png");
                using var generator = new QRCodeGenerator();
                using var data = generator.CreateQrCode(value, QRCodeGenerator.ECCLevel.M);
                using var qr = new PngByteQRCode(data);
                await File.WriteAllBytesAsync(path, qr.GetGraphic(6));
                string decoded = MigaQrScanWindow.ReadInvitationImage(path);
                Check(decoded == value, "QR image changed the original invitation");
                await VerifyPreviewAsync(decoded, title);
            }

            var png = Path.Combine(dir, "vpn.png");
            var bitmap = BitmapDecoder.Create(new Uri(png), BitmapCreateOptions.None, BitmapCacheOption.OnLoad).Frames[0];
            var gray = new FormatConvertedBitmap(bitmap, PixelFormats.Gray8, null, 0);
            byte[] pixels = new byte[gray.PixelWidth * gray.PixelHeight];
            gray.CopyPixels(pixels, gray.PixelWidth, 0);
            Check(InvitationQrReader.ReadFrame(pixels, gray.PixelWidth, gray.PixelHeight) == vpn,
                "scanner could not read the synthetic camera frame");

            var blank = Path.Combine(dir, "without-qr.png");
            var white = BitmapSource.Create(32, 32, 96, 96, PixelFormats.Gray8, null, Enumerable.Repeat((byte)255, 1024).ToArray(), 32);
            var pngEncoder = new PngBitmapEncoder();
            pngEncoder.Frames.Add(BitmapFrame.Create(white));
            using (var stream = File.Create(blank)) pngEncoder.Save(stream);

            async Task DriveAddAsync(string? file, string? pasted, string? expected, string? errorText = null)
            {
                int picks = 0;
                var add = new MigaAddServerWindow(window, _ => { picks++; return file; });
                Exception? failure = null;
                _ = add.Dispatcher.InvokeAsync(async () =>
                {
                    try
                    {
                        Button ButtonNamed(string label) => Elements(add).OfType<Button>()
                            .Single(button => Equals(button.Content, label));
                        Check(ButtonNamed("Считать QR-код камерой").IsVisible, "the camera input is missing");
                        void Click(string label) => ButtonNamed(label).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        if (pasted != null)
                        {
                            Click("Вставить текст");
                            Elements(add).OfType<TextBox>().Single().Text = pasted;
                            Click("Открыть");
                        }
                        else
                        {
                            Click("Открыть файл");
                            if (expected == null)
                            {
                                var deadline = DateTime.UtcNow.AddSeconds(3);
                                while (!ButtonNamed("Открыть файл").IsEnabled && DateTime.UtcNow < deadline)
                                    await Task.Delay(10);
                                Check(add.IsVisible && ButtonNamed("Открыть файл").IsEnabled, "add dialog did not return after failure");
                                if (errorText != null)
                                    Check(Elements(add).OfType<TextBlock>().Any(text => text.Text == errorText), "incorrect non-QR feedback");
                                add.Close();
                            }
                        }
                    }
                    catch (Exception error) { failure = error; add.Close(); }
                }, DispatcherPriority.Background);
                string? result = add.Read();
                if (failure != null) throw failure;
                Check(result == expected && picks == (pasted == null ? 1 : 0), "add entry picked a file again or misread input");
                if (result != null)
                    await VerifyPreviewAsync(result, MigaIncomingData.Decode(result).AdminInvitation == null
                        ? "Импорт .miga" : "Административное приглашение MIGA");
            }

            await DriveAddAsync(Path.Combine(dir, "vpn.miga"), null, vpn);
            await DriveAddAsync(Path.Combine(dir, "administration.png"), null, admin);
            await DriveAddAsync(blank, null, null, "QR-код не найден.");
            await DriveAddAsync(null, null, null);
            await DriveAddAsync(null, vpn, vpn);

            try
            {
                MigaIncomingData.ValidateQr(settings);
                throw new InvalidOperationException("settings accepted from a QR");
            }
            catch (InvalidDataException) { }
            Check((await config.LoadAsync()).Servers.Count == 0 && !File.Exists(adminConfig.FilePath),
                "reading or cancelling a preview saved a profile or grant");
        }
        finally { window.Close(); }
        Console.WriteLine("MIGA inputs: settings/VPN/admin .miga, VPN/admin PNG QR, correct WPF previews, Add Server file/text, non-QR and cancellation passed");
    }

    private static IEnumerable<DependencyObject> Elements(DependencyObject root)
    {
        yield return root;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            foreach (var child in Elements(VisualTreeHelper.GetChild(root, i))) yield return child;
    }

    private static void Check(bool passed, string error)
    {
        if (!passed) throw new InvalidOperationException(error);
    }

    private sealed class Offline : ILocalServiceManager
    {
        public System.ServiceProcess.ServiceControllerStatus? GetStatus() => System.ServiceProcess.ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException();
        public void Stop() => throw new InvalidOperationException();
        public void ReloadConfig() => throw new InvalidOperationException();
        public Task ReloadAndWaitForAppliedConfigurationAsync(string path, string revision, CancellationToken cancellationToken) =>
            throw new InvalidOperationException();
    }

    public class MockDialogs : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowError)) throw new InvalidOperationException((string?)args?[0]);
            return method?.ReturnType == typeof(bool) ? false : null;
        }
    }
}
