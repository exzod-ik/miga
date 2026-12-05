using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32;
using System;
using System.IO;
using System.Security.Principal;
using System.Windows;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

namespace MIGA_Agent
{
    public partial class App : Application
    {
        private static IHost? _host;
        private Mutex? instance;
        private bool ownsInstance;

        public static IServiceProvider Services => _host?.Services ?? throw new InvalidOperationException("Host is not built.");

        private readonly CancellationTokenSource activationStopping = new();

        protected override async void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            using var identity = WindowsIdentity.GetCurrent();
            instance = new Mutex(false, @"Local\MIGA.Client.Gui.v2-" + identity.User?.Value);
            try { ownsInstance = instance.WaitOne(0); } catch (AbandonedMutexException) { ownsInstance = true; }

            if (!ownsInstance)
            {
                try
                {
                    string? invitation = await ReadActivationAsync(e.Args);
                    if (invitation != null) await ClientFileActivation.ForwardAsync(invitation);
                    else MessageBox.Show("MIGA уже открыт.", "MIGA");
                }
                catch
                {
                    MessageBox.Show("Не удалось передать приглашение в открытое окно MIGA. Откройте файл из этого окна.",
                        "MIGA", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                Shutdown();
                return;
            }

            ThemePreference.Apply(this, ThemePreference.Read(ThemePreference.FilePath));
            SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;
            _host = CreateHostBuilder().Build();
            await _host.StartAsync();

            var window = Services.GetRequiredService<MainWindow>();
            MainWindow = window;
            window.Show();
            var model = Services.GetRequiredService<MainViewModel>();
            await model.Initialization;
            if (activationStopping.IsCancellationRequested) return;

            async Task OpenInvitationAsync(string invitation)
            {
                try
                {
                    if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
                    window.Activate();
                    await window.OpenUserPackageAsync(invitation);
                }
                catch (Exception error)
                {
                    Services.GetRequiredService<IDialogService>().ShowError(
                        error is InvalidDataException or IOException ? error.Message : "Не удалось импортировать приглашение MIGA.");
                }
            }

            try
            {
                string? invitation = await ReadActivationAsync(e.Args);
                if (invitation != null) await OpenInvitationAsync(invitation);
            }
            catch (Exception error)
            {
                Services.GetRequiredService<IDialogService>().ShowError(
                    error is InvalidDataException ? error.Message : "Не удалось открыть приглашение MIGA.");
            }
            if (!activationStopping.IsCancellationRequested)
                _ = ClientFileActivation.ListenAsync(OpenInvitationAsync, activationStopping.Token);
        }

        private static async Task<string?> ReadActivationAsync(string[] args) => args switch
        {
            ["--invitation-pipe", var id] => await InvitationHandoff.ReceiveAsync(id),
            [var path] => await ClientFileActivation.ReadFileAsync(path),
            _ => null
        };


        private static IHostBuilder CreateHostBuilder()
        {
            return Host.CreateDefaultBuilder()
                .ConfigureServices((context, services) =>
                {
                    // Регистрация сервисов
                    services.AddSingleton<ILocalServiceManager, LocalServiceManager>();
                    services.AddSingleton<IClientConfigService, ClientConfigService>();

                    services.AddSingleton<NotificationCenter>();
                    services.AddSingleton<IDialogService, DialogService>();

                    // Регистрация ViewModel и окон
                    services.AddSingleton<MainViewModel>();
                    services.AddSingleton<MainWindow>();
                });
        }

        private void OnUserPreferenceChanged(object sender, UserPreferenceChangedEventArgs e)
        {
            _ = Dispatcher.InvokeAsync(() => ThemePreference.Apply(this, ThemePreference.Selected));
        }

        protected override async void OnExit(ExitEventArgs e)
        {
            SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged;
            activationStopping.Cancel();
            if (_host != null)
            {
                await _host.StopAsync();
                _host.Dispose();
            }
            if (ownsInstance) instance?.ReleaseMutex();
            instance?.Dispose();
            base.OnExit(e);
        }
    }
}