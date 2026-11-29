using System.IO;
using System.ServiceProcess;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

internal sealed record ExchangeContext(ClientConfigSnapshot Disk, ClientConfig Current, bool HasDraft);

public partial class MainViewModel
{
    private PackageRoutingPreference? _pendingPackageRouting;
    private bool _exchangeBusy;
    private bool _exchangeNeedsReload;
    private ClientConfigSnapshot? _exchangeAppliedBase;
    public bool ExchangeNeedsReload => _exchangeNeedsReload;
    public bool HomeShowApply => _localState == System.ServiceProcess.ServiceControllerStatus.Running && HasPreparedChanges;

    internal async Task<ExchangeContext> ReadExchangeAsync()
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning ||
            _serviceTransitionInProgress || Servers.Any(tab => tab.IsBusy))
            throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        var disk = await _configService.ReadSnapshotAsync();
        bool dirty = HasUnsavedChanges;
        var current = dirty ? CaptureClientConfig() : disk.Config;
        ClientConfigCodec.Validate(current);
        return new(disk, current, dirty);
    }

    internal Task<string> ReadExchangeAccessAsync(string id) => _profileAccess.ExportAccessAsync(id);

    internal async Task<bool> ApplyExchangeAsync(ExchangeContext context, ExchangePreview preview)
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning || _serviceTransitionInProgress ||
            Servers.Any(tab => tab.IsBusy)) throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        _exchangeBusy = true;
        NotifyHomeStatus();
        var staged = new List<string>();
        bool saved = false;
        try
        {
            if ((await _configService.ReadSnapshotAsync()).Revision != context.Disk.Revision)
                throw new IOException("Конфигурация изменилась. Откройте файл и подтвердите новый предпросмотр.");
            if (HasUnsavedChanges != context.HasDraft ||
                context.HasDraft && !SameConfig(context.Current, CaptureClientConfig()))
                throw new IOException("Настройки были изменены. Откройте файл и подтвердите новый предпросмотр.");
            if (preview.Access.Count == 0 && !context.HasDraft && SameConfig(context.Disk.Config, preview.Config))
                return false;
            foreach (var access in preview.Access)
            {
                string id = await _profileAccess.ImportNewAsync(access.Invitation, []);
                staged.Add(id);
                UserPackageExchange.RemapProfileId(preview.Config, access.Target.ProfileId!, id);
                access.Target.ProfileId = id;
            }
            var installed = preview.Config;
            ClientDraft? preserved = null;
            if (!BuildPreparedDraft().IsEmpty)
            {
                installed = System.Text.Json.JsonSerializer.Deserialize<ClientConfig>(
                    System.Text.Json.JsonSerializer.Serialize(preview.Config))!;
                KeepEffectiveRulesAndOptions(installed, context.Disk.Config);
                preserved = BuildDraft(installed, preview.Config.Servers, preview.Config.TunnelMaxMss.ToString(),
                    preview.Config.LogLevel, preview.Config.DnsResolverEnabled);
            }
            if (!await _configService.TrySaveAsync(installed, context.Disk))
                throw new IOException("Конфигурация изменилась. Откройте файл и подтвердите новый предпросмотр.");

            saved = true;
            var drafts = Servers.Where(tab => tab.IsDirty && !tab.RequiresInvitation && string.IsNullOrWhiteSpace(tab.ProfileId)).ToArray();
            var selectedDraft = drafts.FirstOrDefault(tab => tab == SelectedServer);
            ShowClientConfig(installed);
            if (preserved != null) RestoreDesiredRules(preserved);
            PersistPreparedDraft();
            if (drafts.Length > 0 && Servers.Count == 1 && !Servers[0].RequiresInvitation && string.IsNullOrWhiteSpace(Servers[0].ProfileId))
            {
                UnhookTabHandlers(Servers[0]);
                Servers.Clear();
            }
            foreach (var draft in drafts)
            {
                HookTabHandlers(draft);
                Servers.Add(draft);
            }
            SelectedServer = selectedDraft ?? SelectedServer ?? Servers.FirstOrDefault();
            NotifyClientSettingsChanged();
            await UpdateServiceStatusAsync(reportError: false);
            if (_localState == ServiceControllerStatus.Running)
            {
                if (!_exchangeNeedsReload)
                {
                    _exchangeAppliedBase = context.Disk.Revision is { } priorRevision &&
                        await ConfirmAppliedRevisionAsync(priorRevision)
                        ? context.Disk : null;
                }
                _exchangeNeedsReload = true;
                NotifyHomeStatus();
                if (preview.ApplyToEmptyService && !context.HasDraft && context.Disk.Config.Servers.Count == 0 &&
                    context.Disk.Revision is { } oldRevision &&
                    await _localService.HasAppliedConfigurationAsync(_configService.ConfigFilePath, oldRevision))
                {
                    var written = await _configService.ReadSnapshotAsync();
                    if (written.Revision is { } revision && SameConfig(written.Config, installed))
                        _exchangeNeedsReload = !await ReloadLocalServiceAsync(expectedRevision: revision, reportOutcome: false);
                    if (!_exchangeNeedsReload)
                    {
                        _exchangeAppliedBase = null;
                        await RefreshHomeSessionAsync();
                    }
                    NotifyHomeStatus();
                }
            }
            return true;
        }
        finally
        {
            try
            {
                if (!saved)
                {
                    bool cleanupFailed = false;
                    foreach (string id in staged)
                    {
                        try { await _profileAccess.RemoveUnreferencedAccessAsync(id); }
                        catch (Exception) { cleanupFailed = true; }
                    }
                    if (cleanupFailed) _dialogService.ShowWarning("Не удалось очистить временные VPN-профили, не включённые в конфигурацию.");
                }
            }
            finally
            {
                _exchangeBusy = false;
                NotifyHomeStatus();
            }
        }
    }

    private async Task<bool> ConfirmAppliedRevisionAsync(string revision)
    {
        try { return await _localService.HasAppliedConfigurationAsync(_configService.ConfigFilePath, revision); }
        catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException or OperationCanceledException)
        {
            return false;
        }
    }

    private static bool SameConfig(ClientConfig left, ClientConfig right) =>
        System.Text.Json.JsonSerializer.Serialize(left) == System.Text.Json.JsonSerializer.Serialize(right);
}
