using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using MIGA_Agent.Services;
using System.IO;
using System.Security.Cryptography;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private SshPasswordStore? sshPasswords;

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
    public bool CanOptInToSshPasswordSave => sshPasswords != null && !HasSavedSshPassword;

    internal void ConfigureSshPasswords(SshPasswordStore store, Guid? id)
    {
        sshPasswords = store;
        SshCredentialId = id;
        RefreshSavedSshPassword();
    }

    internal bool RemoveSavedSshPassword()
    {
        try
        {
            if (SshCredentialId is { } id) sshPasswords?.Remove(id);
            SshCredentialId = null;
            RefreshSavedSshPassword();
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            _dialogService.ShowError("Не удалось удалить сохранённый пароль SSH. Запись VPS оставлена в списке.");
            return false;
        }
    }

    private SshPasswordStore.Credential? ReadSavedSshPassword() =>
        sshPasswords?.Read(SshCredentialId, ServerIp, DefaultSshPort, ServerSshUser);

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

    private void SaveAuthenticatedSshPassword(string host, string user, string password)
    {
        if (sshPasswords == null) return;
        try
        {
            if (_sshManager.ConnectedHostFingerprint is not { } fingerprint)
                throw new CryptographicException("SSH host key was unavailable.");
            Guid id = SshCredentialId ?? Guid.NewGuid();
            sshPasswords.Save(id, new(host, DefaultSshPort, user, fingerprint, password));
            SshCredentialId = id;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException)
        {
            _dialogService.ShowWarning("SSH подключён. Не удалось сохранить пароль на этом устройстве.");
        }
    }
}
