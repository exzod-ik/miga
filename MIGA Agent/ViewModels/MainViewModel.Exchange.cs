using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

internal sealed record ExchangeContext(ClientConfigSnapshot Disk, ClientConfig Current, bool HasPendingEdits);

public partial class MainViewModel
{
    private PackageRoutingPreference? _pendingPackageRouting;
    private readonly Dictionary<string, string> _pendingInvitations = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<JsonElement>> _pendingPortUpdates = new(StringComparer.Ordinal);
    private string _savedThemePreference = ThemePreference.Selected;
    private string? _pendingThemePreference;
    internal Action<string>? SaveThemePreference { get; set; }
    private bool _exchangeBusy;
    private bool _exchangeNeedsReload;
    public bool ExchangeNeedsReload => _exchangeNeedsReload;

    internal async Task<ExchangeContext> ReadExchangeAsync()
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning ||
            _serviceTransitionInProgress || Servers.Any(tab => tab.IsBusy))
            throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        var disk = await _configService.ReadSnapshotAsync();
        ObserveNegotiatedProtocols(disk.Config);
        if (_effectiveConfig is not { } effective || !SameConfig(effective, disk.Config))
            throw new IOException("Действующая конфигурация изменилась. Откройте MIGA заново.");
        bool dirty = HasClientEdits;
        var current = dirty ? CaptureClientConfig() : disk.Config;
        ClientConfigCodec.Validate(current);
        return new(disk, current, dirty);
    }

    internal Task<string> ReadExchangeAccessAsync(string id) =>
        _pendingInvitations.TryGetValue(id, out var invitation) ? Task.FromResult(invitation) :
        _profileAccess.ExportAccessAsync(Servers.FirstOrDefault(tab => tab.ProfileId == id)?.StoredCredentialId ?? id);

    internal async Task<bool> StageExchangeAsync(ExchangeContext context, ExchangePreview preview)
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning || _serviceTransitionInProgress ||
            Servers.Any(tab => tab.IsBusy)) throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        _exchangeBusy = true;
        NotifyHomeStatus();
        try
        {
            if ((await _configService.ReadSnapshotAsync()).Revision != context.Disk.Revision)
                throw new IOException("Конфигурация изменилась. Откройте файл и подтвердите новый предпросмотр.");
            if (HasClientEdits != context.HasPendingEdits ||
                context.HasPendingEdits && !SameConfig(context.Current, CaptureClientConfig()))
                throw new IOException("Настройки были изменены. Откройте файл и подтвердите новый предпросмотр.");
            bool configChanged = preview.Access.Count != 0 || !SameConfig(context.Current, preview.Config);
            bool themeChanged = preview.Theme is { } theme && theme != (_pendingThemePreference ?? _savedThemePreference);
            if (themeChanged) StageThemePreference(preview.Theme!);
            if (!configChanged)
            {
                UpdatePendingEdits();
                return themeChanged;
            }

            var unconfiguredTabs = Servers.Where(tab => tab.IsDirty && !tab.CanShareProfile).ToArray();
            var selectedUnconfiguredTab = unconfiguredTabs.FirstOrDefault(tab => tab == SelectedServer);
            foreach (var access in preview.Access)
                _pendingInvitations[access.Target.ProfileId!] = access.Invitation;
            ShowClientConfig(preview.Config, context.Disk.Config, offerSplit: !preview.IncludesRoutingMode);
            if (unconfiguredTabs.Length > 0 && Servers.Count == 1 && !Servers[0].CanShareProfile)
            {
                UnhookTabHandlers(Servers[0]);
                Servers.Clear();
            }
            foreach (var tab in unconfiguredTabs)
            {
                HookTabHandlers(tab);
                Servers.Add(tab);
            }
            SelectedServer = selectedUnconfiguredTab ?? SelectedServer ?? Servers.FirstOrDefault();
            DropUnusedPendingInvitations();
            UpdatePendingEdits();
            return true;
        }
        finally
        {
            _exchangeBusy = false;
            NotifyHomeStatus();
        }
    }

    private void DropUnusedPendingInvitations()
    {
        foreach (var id in _pendingInvitations.Keys.Where(id => !Servers.Any(tab => tab.ProfileId == id)).ToArray())
            _pendingInvitations.Remove(id);
        foreach (var id in _pendingPortUpdates.Keys.Where(id => !Servers.Any(tab => tab.ProfileId == id)).ToArray())
            _pendingPortUpdates.Remove(id);
    }

    private void StagePortUpdate(string id, JsonElement update)
    {
        if (!_pendingPortUpdates.TryGetValue(id, out var updates)) _pendingPortUpdates.Add(id, updates = []);
        updates.Add(update);
    }

    internal void StageThemePreference(string theme)
    {
        _pendingThemePreference = theme == _savedThemePreference ? null : theme;
        UpdatePendingEdits();
    }

    private void CommitThemePreference()
    {
        if (_pendingThemePreference is { } theme) SaveThemeImmediately(theme);
    }

    internal void SaveThemeImmediately(string theme)
    {
        if (theme != _savedThemePreference) SaveThemePreference?.Invoke(theme);
        _savedThemePreference = theme;
        _pendingThemePreference = null;
        UpdatePendingEdits();
    }

    private static bool SameConfig(ClientConfig left, ClientConfig right) =>
        System.Text.Json.JsonSerializer.Serialize(left) == System.Text.Json.JsonSerializer.Serialize(right);
}
