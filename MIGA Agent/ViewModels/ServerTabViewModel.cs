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
        private readonly IDialogService _dialogService;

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

        internal const string PendingInvitationText = "Приглашение будет добавлено после применения изменений.";
        internal const string PendingPortsText = "Новый диапазон ожидает применения изменений.";

        internal void SetInvitationForEditing(string id, ProtocolInvitation invitation)
        {
            ProfileId = id;
            _protocol = invitation.Protocol;
            RequiresInvitation = false;
            ConnectionStatus = PendingInvitationText;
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
        [NotifyPropertyChangedFor(nameof(DisplayedConnectionStatus), nameof(ConnectionIndicator), nameof(ConnectionDetails))]
        private string? _connectionStatus = "Не настроен: добавьте приглашение";

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(DisplayedConnectionStatus), nameof(ConnectionIndicator), nameof(ConnectionDetails))]
        private ProfileSessionStatus? _sessionStatus;

        private (string Text, string Indicator) ConnectionDisplay =>
            ConnectionStatus is { } setup ? (setup, "Pending") :
            !Enabled ? ("Отключено в настройках", "Inactive") :
            SessionStatus?.State switch
            {
                "unused" => ("Не используется", "Inactive"),
                "stopped" => ("Служба остановлена", "Inactive"),
                "ready" => ("Подключено", "Ready"),
                "connecting" => ("Подключение…", "Pending"),
                "recovering" => ("Восстановление…", "Pending"),
                "unavailable" => ("Недоступно", "Unavailable"),
                _ => ("Нет данных", "Pending")
            };

        private string ConfirmedProtocol => Enabled && ConnectionStatus == null && SessionStatus is { } status
            ? ProtocolCatalog.Current.Transport(status.Protocol)?.ConfirmedVersion(status.State, status.Generation) ?? "—"
            : "—";

        public string DisplayedConnectionStatus => $"{ConnectionDisplay.Text} · Протокол {ConfirmedProtocol}";
        public string ConnectionIndicator => ConnectionDisplay.Indicator;

        public string? ConnectionDetails
        {
            get
            {
                if (!Enabled || ConnectionStatus != null ||
                    SessionStatus is not { State: "connecting" or "recovering" or "unavailable" } status)
                    return null;
                string? cause = (status.Reason ?? status.TransportFailure) switch
                {
                    "encode" => "Не удалось сформировать запрос на подключение.",
                    "invalid_identity" => "Не удалось сформировать данные для идентификации клиента.",
                    "noise_start" => "Не удалось начать защищённое соединение.",
                    "noise_reply" => "Не удалось проверить ответ сервера при установке защищённого соединения.",
                    "resume_mismatch" => "Параметры восстановленного соединения не совпадают с прежними.",
                    "invitation_busy" or "invitation_limit" => "Достигнут лимит одновременных подключений по приглашению.",
                    "server_busy" or "server_limit" => "Достигнут лимит подключений к серверу.",
                    "allocate_denied" => "Сервер отказал в выделении ресурсов для подключения.",
                    "binding_denied" => "Сервер отклонил привязку канала.",
                    "probe_timeout" => "Сервер не ответил вовремя при проверке связи.",
                    "login_timeout" => "Сервер не ответил вовремя при входе.",
                    "commit_unknown" => "Не удалось подтвердить установку соединения.",
                    "commit_expired" => "Истёк срок подтверждения соединения.",
                    "channel_expired" => "Истёк срок действия канала.",
                    "allocation_expired" => "Истёк срок выделения ресурсов для подключения.",
                    "renewal_timeout" => "Сервер не ответил вовремя при продлении соединения.",
                    _ => null
                };
                return cause != null && status.RetryAfterMs > 0
                    ? $"{cause} Повтор через {Math.Ceiling(status.RetryAfterMs / 1000.0)} с."
                    : cause;
            }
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
            IDialogService dialogService,
            Func<ServerTabViewModel, string, Task> stageInvitation, Func<ServerTabViewModel, Task> refreshControlPorts,
            Action<string, JsonElement> stagePortUpdate)
        {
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
        [NotifyPropertyChangedFor(nameof(DisplayedConnectionStatus), nameof(ConnectionIndicator), nameof(ConnectionDetails))]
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
                ConnectionStatus = RequiresInvitation || string.IsNullOrWhiteSpace(ProfileId) ? "Не настроен: добавьте приглашение" : null;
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
