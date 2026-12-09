using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private SshPasswordStore? sshPasswords;
    private Guid? previousSshCredentialId;
    internal SshPasswordStore.Credential? PendingSshPassword { get; private set; }

    [ObservableProperty]
    private Guid? _sshCredentialId;

    [ObservableProperty]
    private bool _saveSshPassword;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSshPasswordInput), nameof(ShowSavedSshPassword), nameof(CanOptInToSshPasswordSave))]
    private bool _isEditingSshPassword;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSshPasswordInput), nameof(ShowSavedSshPassword), nameof(CanOptInToSshPasswordSave))]
    private bool _hasSavedSshPassword;

    public bool CanEditSavedSshPassword => !IsSshConnected;

    public bool ShowSshPasswordInput => !HasSavedSshPassword || IsEditingSshPassword;
    public bool ShowSavedSshPassword => HasSavedSshPassword && !IsEditingSshPassword;
    public string SavedSshPasswordLabel => PendingSshPassword == null ? "Пароль сохранён" : "Пароль ожидает сохранения";
    public bool CanOptInToSshPasswordSave => sshPasswords != null && !HasSavedSshPassword;

    internal void ConfigureSshPasswords(SshPasswordStore store, Guid? id)
    {
        sshPasswords = store;
        SshCredentialId = id;
        RefreshSavedSshPassword();
    }

    internal void AcceptSavedSshPassword()
    {
        PendingSshPassword = null;
        previousSshCredentialId = null;
        RefreshSavedSshPassword();
        OnPropertyChanged(nameof(SavedSshPasswordLabel));
    }

    private void ClearMismatchedPendingSshPassword()
    {
        if (PendingSshPassword is not { } password || (password.Host == ServerIp && password.User == ServerSshUser)) return;
        PendingSshPassword = null;
        SshCredentialId = previousSshCredentialId;
        previousSshCredentialId = null;
        OnPropertyChanged(nameof(SavedSshPasswordLabel));
    }

    private SshPasswordStore.Credential? ReadSavedSshPassword() =>
        PendingSshPassword is { } password
            ? sshPasswords?.Matches(password, ServerIp, DefaultSshPort, ServerSshUser) == true ? password : null
            : sshPasswords?.Read(SshCredentialId, ServerIp, DefaultSshPort, ServerSshUser);

    private void RefreshSavedSshPassword() => HasSavedSshPassword = ReadSavedSshPassword() != null;

    [RelayCommand]
    private void EditSshPassword()
    {
        if (!CanEditSavedSshPassword || !HasSavedSshPassword) return;
        ServerSshPassword = string.Empty;
        SaveSshPassword = false;
        IsEditingSshPassword = true;
    }

    [RelayCommand]
    private void CancelSshPasswordEdit()
    {
        ServerSshPassword = string.Empty;
        SaveSshPassword = false;
        IsEditingSshPassword = false;
        RefreshSavedSshPassword();
    }

    private void StageAuthenticatedSshPassword(string host, string user, string password)
    {
        if (sshPasswords == null || _sshManager.ConnectedHostFingerprint is not { } fingerprint) return;
        var credential = new SshPasswordStore.Credential(host, DefaultSshPort, user, fingerprint, password);
        if (!sshPasswords.Matches(credential, host, DefaultSshPort, user))
        {
            _dialogService.ShowWarning("Ключ SSH изменился. Пароль не добавлен к изменениям.");
            return;
        }
        if (PendingSshPassword is null)
        {
            previousSshCredentialId = SshCredentialId;
            PendingSshPassword = credential;
            SshCredentialId = Guid.NewGuid();
        }
        else
        {
            PendingSshPassword = credential;
        }
        OnPropertyChanged(nameof(SavedSshPasswordLabel));
    }
}
