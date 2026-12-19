using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using MIGA_Agent.Helpers;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.Views.Dialogs;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text;
using System.Windows;
using System.Threading.Tasks;

namespace MIGA_Agent.ViewModels
{
    public partial class ServerTabViewModel : ObservableObject
    {
        private readonly ILocalServiceManager _localService;
        private readonly IDialogService _dialogService;
        private const string PendingInvitationsStatus = "Туннели отключены до применения настроек. Добавьте приглашения для остальных включённых подключений или отключите их.";

        private readonly Func<ServerTabViewModel, string, Task> _stageInvitation;
        private readonly Func<ServerTabViewModel, Task> _refreshControlPorts;
        private readonly Action<string, JsonElement> _stagePortUpdate;

        [RelayCommand]
        private void OpenDiagnostics()
        {
            try
            {
                var window = new DiagnosticsWindow([this], this) {Owner = Application.Current.MainWindow};
                window.Show();
            }
            catch (Exception error) { _dialogService.ShowError($"Не удалось открыть профиль диагностики: {error.Message}"); }
        }

        [RelayCommand]
        private Task ImportInvitation() => ImportFileAsync(false);

        [RelayCommand]
        private Task ImportPorts() => ImportFileAsync(true);

        private async Task ImportFileAsync(bool portsOnly)
        {
            if (IsBusy) return;
            var dialog = portsOnly
                ? new OpenFileDialog { Title = "Загрузить .miga-ports", Filter = "Порты MIGA (*.miga-ports)|*.miga-ports" }
                : new OpenFileDialog { Title = "Открыть файл MIGA", Filter = "Файлы MIGA (*.miga;*.miga-ports)|*.miga;*.miga-ports|Текстовые файлы (*.txt)|*.txt|Все файлы (*.*)|*.*" };
            if (dialog.ShowDialog() != true) return;
            IsBusy = true;
            try
            {
                if (new FileInfo(dialog.FileName).Length > 16384)
                    throw new InvalidDataException("Файл приглашения слишком большой.");
                var value = (await File.ReadAllTextAsync(dialog.FileName)).Trim();
                if (portsOnly || Path.GetExtension(dialog.FileName).Equals(".miga-ports", StringComparison.OrdinalIgnoreCase))
                    await StageControlPortUpdateAsync(value);
                else
                    await ApplyInvitationAsync(value);
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or ControlPortsProfileException ? error.Message :
                    "Не удалось импортировать приглашение. Проверьте доступность локальной службы и права доступа.");
            }
            finally { IsBusy = false; }
        }

        [RelayCommand]
        private async Task ImportQr()
        {
            if (IsBusy) return;
            var dialog = new OpenFileDialog { Title = "QR приглашения", Filter = "Изображения (*.png;*.jpg;*.jpeg;*.bmp)|*.png;*.jpg;*.jpeg;*.bmp" };
            if (dialog.ShowDialog() != true) return;
            IsBusy = true;
            try { await ApplyInvitationAsync(InvitationQrReader.Read(dialog.FileName)); }
            catch (Exception error) { _dialogService.ShowError(error is InvalidDataException ? error.Message : "Не удалось прочитать приглашение из QR."); }
            finally { IsBusy = false; }
        }

        public Task ApplyInvitationAsync(string value) => _stageInvitation(this, value);

        internal void SetInvitationForEditing(string id, ProtocolInvitation invitation)
        {
            ProfileId = id;
            _protocol = invitation.Protocol;
            RequiresInvitation = false;
            ConnectionStatus = "Приглашение будет добавлено после применения изменений.";
            ServerIp = invitation.Host;
            ControlPortsStart = invitation.FirstPort;
            ControlPortsEnd = invitation.LastPort;
            MarkDirty();
        }

        [RelayCommand]
        private void PasteInvitation()
        {
            if (IsBusy) return;
            new InvitationWindow(ApplyInvitationAsync, false) { Owner = Application.Current.MainWindow }.ShowDialog();
        }

        [ObservableProperty]
        private bool _requiresInvitation;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(DisplayedConnectionStatus))]
        private string _connectionStatus = "Не настроен: добавьте приглашение";

        public string DisplayedConnectionStatus => Enabled ? ConnectionStatus : "Подключение отключено в настройках";

        [RelayCommand]
        private async Task CheckProtocolV2Status()
        {
            if (IsBusy) return;
            if (string.IsNullOrEmpty(ProfileId))
            {
                _dialogService.ShowWarning("Сначала импортируйте приглашение MIGA.");
                return;
            }
            IsBusy = true;
            try
            {
                await RefreshProtocolV2StatusAsync();
            }
            finally { IsBusy = false; }
        }

        private async Task RefreshProtocolV2StatusAsync()
        {
            var serviceStatus = await Task.Run(_localService.GetStatus);
            if (serviceStatus != System.ServiceProcess.ServiceControllerStatus.Running)
            {
                ConnectionStatus = serviceStatus == null
                    ? "Не удалось получить состояние локальной службы. Проверьте установку и права доступа."
                    : serviceStatus == System.ServiceProcess.ServiceControllerStatus.StartPending
                        ? "Туннель запускается. Повторите проверку подключения."
                        : "Туннель не запущен. Нажмите «Запустить».";
                return;
            }
            ClientConfig config;
            try { config = await new ClientConfigService().LoadAsync(); }
            catch
            {
                ConnectionStatus = "Не удалось прочитать сохранённую конфигурацию. Проверьте файл настроек клиента.";
                return;
            }
            if (config.Servers.Any(server => server.Enabled && server.RequiresInvitation))
            {
                ConnectionStatus = PendingInvitationsStatus;
                return;
            }
            try
            {
                var state = await new ProfileService().GetSessionStatusAsync(ProfileId ?? throw new InvalidOperationException());
                if (state.Protocol == "3.0")
                {
                    var stage = (state.Reason ?? state.Stage) switch
                    {
                        "allocate_denied" => "отказ Allocate",
                        "binding_denied" => "ошибка привязки",
                        "invitation_limit" or "server_limit" => "лимит подключений",
                        "probe_timeout" => "нет ответа на пробу",
                        "login_timeout" => "нет ответа 3.0",
                        "commit_unknown" or "uncertain" or "status" => "Commit не подтверждён",
                        "commit_expired" or "channel_expired" or "allocation_expired" or "renewal_timeout" => "срок канала истёк",
                        "ready" => "подключено",
                        "probe" => "проба",
                        "allocate" => "Allocate",
                        "channel_bind" => "ChannelBind",
                        "bind" => "привязка",
                        "noise" => "Noise",
                        "commit" => "Commit",
                        "failed" => "ошибка входа",
                        _ => "подключение"
                    };
                    ConnectionStatus = $"3.0 · {stage}" + (state.Generation == 0 ? "" :
                        $" · поколение {state.Generation} · {(state.Ipv6 ? "IPv4 + IPv6" : "IPv4")}");
                    return;
                }
                ConnectionStatus = state.State switch
                {
                    "ready" => state.Protocol == null ? "Подключено" :
                        $"Подключено · {state.Protocol} · {(state.Ipv6 ? "IPv4 + IPv6 (2.2)" : "IPv4")}",
                    "connecting" => "Подключение выполняется",
                    "recovering" => "Восстановление подключения",
                    _ => state.State == "unavailable" && state.Reason is not null
                        ? BusyStatus(state)
                        : "Сервер недоступен, приглашение недействительно либо расходится время"
                };
            }
            catch (ProfileNotPublishedException)
            {
                ConnectionStatus = "Ожидаем, пока локальная служба применит настройки подключения.";
            }
            catch
            {
                ConnectionStatus = "Не удалось проверить подключение. Проверьте локальную службу и права доступа.";
            }
        }

        private static string BusyStatus(ProfileSessionStatus status)
        {
            string cause = status.Reason == "invitation_busy"
                ? "Приглашение уже используется: достигнут лимит одновременных подключений."
                : "Сервер занят: достигнут общий лимит сеансов.";
            int seconds = status.RetryAfterMs > 0 ? Math.Max(1, (int)Math.Ceiling(status.RetryAfterMs / 1000.0)) : 0;
            return seconds > 0 ? $"{cause} Повтор через {seconds} с." : $"{cause} Повторите подключение позже.";
        }

        /// <summary>Вкладка просит удалить сервер (вкладку).</summary>
        public event EventHandler? RemoveRequested;

        /// <summary>Свойства, изменение которых означает несохранённые правки конфига.</summary>
        private static readonly HashSet<string> ConfigProperties = new()
        {
            nameof(ServerIp),
            nameof(ConnectionName),
            nameof(Enabled),
            nameof(HiddenFromRoutes),
            nameof(ProfileId),
            nameof(RequiresInvitation),
            nameof(ControlPortsStart),
            nameof(ControlPortsEnd)
        };

        internal static bool IsConfigurationProperty(string? name) => name != null && ConfigProperties.Contains(name);

        public ServerTabViewModel(
            ILocalServiceManager localService,
            IDialogService dialogService,
            Func<ServerTabViewModel, string, Task> stageInvitation, Func<ServerTabViewModel, Task> refreshControlPorts,
            Action<string, JsonElement> stagePortUpdate)
        {
            _localService = localService;
            _dialogService = dialogService;
            _stageInvitation = stageInvitation;
            _refreshControlPorts = refreshControlPorts;
            _stagePortUpdate = stagePortUpdate;

            LogLevels = new List<string> { "none", "error", "warning", "info", "debug" };

            PropertyChanged += OnSelfPropertyChanged;
            RedirectProcesses.CollectionChanged += (_, _) => OnRulesChanged();
            RedirectIps.CollectionChanged += (_, _) => OnRulesChanged();
            RedirectDomains.CollectionChanged += (_, _) => OnRulesChanged();
        }

        // ========== Публичные свойства ==========

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(TabTitle))]
        [NotifyPropertyChangedFor(nameof(CanUseForFullRouting))]
        [NotifyPropertyChangedFor(nameof(DisplayedConnectionStatus))]
        private bool _enabled = true;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(CanUseForFullRouting))]
        private bool _hiddenFromRoutes;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(DisplayName))]
        [NotifyPropertyChangedFor(nameof(SelectionLabel))]
        [NotifyPropertyChangedFor(nameof(TabTitle))]
        private string _connectionName = string.Empty;

        [ObservableProperty]
        private string? _profileId;

        private ServerProtocol _protocol;

        internal void ObserveNegotiatedProtocol(ServerProtocol negotiated) => _protocol = negotiated;
        public string? SharedId { get; private set; }
        internal string? CredentialId { get; set; }
        internal string? StoredCredentialId => CredentialId ?? ProfileId;
        private List<string>? _packageImportSources;

        public string InvitationMenuTitle => RequiresInvitation || string.IsNullOrWhiteSpace(ProfileId) ? "Добавить приглашение" : "Изменить приглашение";
        public bool CanShareProfile => RequiresInvitation || !string.IsNullOrWhiteSpace(ProfileId);
        public bool CanUseForFullRouting => Enabled && !HiddenFromRoutes && !RequiresInvitation && !string.IsNullOrWhiteSpace(ProfileId);

        partial void OnProfileIdChanged(string? value)
        {
            OnPropertyChanged(nameof(InvitationMenuTitle));
            OnPropertyChanged(nameof(CanShareProfile));
            OnPropertyChanged(nameof(CanUseForFullRouting));
        }

        partial void OnRequiresInvitationChanged(bool value)
        {
            OnPropertyChanged(nameof(InvitationMenuTitle));
            OnPropertyChanged(nameof(CanShareProfile));
            OnPropertyChanged(nameof(CanUseForFullRouting));
        }


        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(DisplayName))]
        [NotifyPropertyChangedFor(nameof(SelectionLabel))]
        [NotifyPropertyChangedFor(nameof(TabTitle))]
        private string _serverIp = string.Empty;

        [ObservableProperty]
        private int _controlPortsStart = 10000;

        [ObservableProperty]
        private int _controlPortsEnd = 15000;

        [ObservableProperty]
        private bool _isBusy = false;

        public bool IsNotBusy => !IsBusy;

        partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(IsNotBusy));

        /// <summary>Есть несохранённые изменения на вкладке.</summary>
        [ObservableProperty]
        private bool _isDirty;

        private bool _suppressDirty;

        private void OnSelfPropertyChanged(object? sender, PropertyChangedEventArgs e)
        {
            if (_suppressDirty)
                return;

            if (IsConfigurationProperty(e.PropertyName))
                MarkDirty();
        }

        private void MarkDirty()
        {
            if (_suppressDirty)
                return;

            IsDirty = true;
        }

        /// <summary>Сбросить признак несохранённых изменений.</summary>
        public void MarkClean() => IsDirty = false;

        /// <summary>Заголовок вкладки.</summary>
        public string DisplayName =>
            string.IsNullOrWhiteSpace(ConnectionName) ? (string.IsNullOrWhiteSpace(ServerIp) ? "Новый сервер" : ServerIp) : ConnectionName;

        public string SelectionLabel => DisplayName == ServerIp ? DisplayName : $"{DisplayName} · {ServerIp}";

        public string TabTitle => Enabled ? DisplayName : DisplayName + " · отключён";

        public List<string> LogLevels { get; }

        // Коллекции перенаправления
        public ObservableCollection<RedirectItemViewModel> RedirectProcesses { get; } = new();
        public ObservableCollection<RedirectItemViewModel> RedirectIps { get; } = new();
        public ObservableCollection<RedirectItemViewModel> RedirectDomains { get; } = new();

        // ========== Загрузка / выгрузка модели ==========

        internal RuleBinding RuleBinding { get; set; } = new();

        public void LoadFrom(ServerEntry entry)
        {
            _suppressDirty = true;
            try
            {
                RuleBinding = entry.Binding.Snapshot();
                _protocol = entry.Protocol;
                HiddenFromRoutes = entry.HiddenFromRoutes;
                Enabled = entry.Enabled && !HiddenFromRoutes;
                ProfileId = entry.ProfileId;
                CredentialId = entry.CredentialId;
                SharedId = entry.SharedId;
                _packageImportSources = entry.PackageImportSources?.ToList();
                RequiresInvitation = entry.RequiresInvitation;
                ConnectionStatus = RequiresInvitation || string.IsNullOrWhiteSpace(ProfileId) ? "Не настроен: добавьте приглашение" : "Подключение не проверено";
                ConnectionName = entry.ConnectionName;
                ServerIp = entry.ServerIp;
                ControlPortsStart = entry.ControlPorts.Start;
                ControlPortsEnd = entry.ControlPorts.End;

                SetItems(RedirectProcesses, entry.RedirectProcesses);
                SetItems(RedirectIps, entry.RedirectIps);
                SetItems(RedirectDomains, entry.RedirectDomains);
            }
            finally
            {
                _suppressDirty = false;
            }

            MarkClean();
        }

        internal long RulesVersion { get; private set; }

        private void OnRulesChanged()
        {
            RulesVersion++;
            MarkDirty();
        }

        public ServerEntry ToServerEntry(bool includeRules = true) => new()
        {
            Protocol = _protocol,
            Enabled = Enabled && !HiddenFromRoutes,
            HiddenFromRoutes = HiddenFromRoutes,
            ProfileId = ProfileId,
            CredentialId = CredentialId,
            SharedId = SharedId,
            PackageImportSources = _packageImportSources?.ToList(),
            RequiresInvitation = RequiresInvitation,
            ConnectionName = ConnectionName,
            ServerIp = ServerIp,
            ControlPorts = new PortRange { Start = ControlPortsStart, End = ControlPortsEnd },
            Binding = includeRules ? RuleBinding.Snapshot() : new(),
            RedirectProcesses = includeRules ? RedirectProcesses.Select(i => i.Value).ToList() : [],
            RedirectIps = includeRules ? RedirectIps.Select(i => i.Value).ToList() : [],
            RedirectDomains = includeRules ? RedirectDomains.Select(i => i.Value).ToList() : []
        };

        private static void SetItems(ObservableCollection<RedirectItemViewModel> target, IEnumerable<string> values)
        {
            target.Clear();
            foreach (var value in values)
                target.Add(new RedirectItemViewModel(value));
        }

        // ========== Команды ==========

        [RelayCommand]
        private void RemoveServer() => RemoveRequested?.Invoke(this, EventArgs.Empty);

        // Работа со списками
        [RelayCommand]
        private void RemoveProcess(object? item) => RemoveItem(RedirectProcesses, item, "Удалить процесс");

        [RelayCommand]
        private void RemoveIp(object? item) => RemoveItem(RedirectIps, item, "Удалить IP");

        [RelayCommand]
        private void RemoveDomain(object? item) => RemoveItem(RedirectDomains, item, "Удалить домен");

        // ========== Приватные методы ==========

        private void RemoveItem(ObservableCollection<RedirectItemViewModel> collection, object? item, string title)
        {
            if (item is not RedirectItemViewModel redirectItem)
                return;

            if (_dialogService.ShowYesNo($"Удалить {redirectItem.Value}?", title))
                collection.Remove(redirectItem);
        }

    }
}
