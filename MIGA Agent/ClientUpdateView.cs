using System.Windows;
using System.Windows.Threading;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Views;

public partial class MainWindow
{
    private readonly ClientUpdates _updates = ClientUpdates.Read();
    private readonly DispatcherTimer _updateTimer = new() { Interval = TimeSpan.FromMinutes(5) };
    private CancellationTokenSource? _download;
    private bool _updating, _startingInstaller;

    private void InitializeUpdates()
    {
        AutoCheck.IsChecked = _updates.Automatic;
        AutoDownload.IsChecked = _updates.Download;
        _updates.ChangeSource(RulesUrl.Text);
        ShowRelease();
        _updateTimer.Tick += async (_, _) => await CheckUpdates(false);
        Loaded += async (_, _) =>
        {
            if (Application.Current is not App || !ReferenceEquals(Application.Current.MainWindow, this)) return;
            try { ClientUpdates.Cleanup(); } catch (Exception error) { UpdateStatus.Text = error.Message; }
            _updateTimer.Start();
            await CheckUpdates(false);
        };
        Closed += (_, _) => { _updateTimer.Stop(); _download?.Cancel(); };
    }

    private void ShowRelease()
    {
        var item = _updates.Available;
        NewVersion.Visibility = item == null ? Visibility.Collapsed : Visibility.Visible;
        NewVersion.Content = $"Доступна {item?.Version}";
        ReleasePanel.Visibility = NewVersion.Visibility;
        LastChecked.Text = _updates.LastCheck == default ? "" : $"Последняя проверка {_updates.LastCheck.ToLocalTime():g}";
        if (item == null) return;
        Changes.Text = item.Changes;
        ReleaseSummary.Text = $"Версия {item.Version} · {item.Size / 1048576.0:F1} МБ";
        InstallUpdate.Content = ClientUpdates.Cached(item) ? "Установить" : "Обновить";
    }

    private void SaveUpdates(object sender, RoutedEventArgs e)
    {
        _updates.Automatic = AutoCheck.IsChecked == true;
        _updates.Download = AutoDownload.IsChecked == true;
        try { _updates.Save(); } catch (Exception error) { UpdateStatus.Text = error.Message; }
    }

    private void Busy(bool value)
    {
        _updating = value;
        SourceEditor.IsEnabled = CheckNow.IsEnabled = ReleaseActions.IsEnabled = !value;
        if (!value) DownloadPanel.Visibility = Visibility.Collapsed;
    }

    private async Task CheckUpdates(bool manual)
    {
        if (_updating || !manual && (!_updates.Automatic || !ClientUpdates.Due(_updates.LastCheck, DateTime.UtcNow))) return;
        Busy(true);
        UpdateStatus.Text = "Проверяем обновления…";
        try
        {
            var source = RuleCatalog.Source;
            _updates.ChangeSource(source);
            _updates.LastCheck = DateTime.UtcNow;
            _updates.Save();
            var item = await ClientUpdates.Check(source);
            if (!IsLoaded) return;
            _updates.Available = item != null && (manual || _updates.Skip != item.Version) ? item : null;
            _updates.Save();
            ShowRelease();
            UpdateStatus.Text = item == null ? "Новых версий нет." : "";
            if (_updates.Available == null || item == null) return;
            if (!manual) _notificationCenter.Show("Доступно обновление", $"M.I.G.A. {item.Version} · Откройте настройки.", NotificationKind.Information);
            if (_updates.Download) await PrepareUpdate(item);
        }
        catch (Exception error) { UpdateStatus.Text = manual ? error.Message : ""; }
        finally { Busy(false); ShowRelease(); }
    }

    private async Task PrepareUpdate(ClientRelease item)
    {
        using var cancel = new CancellationTokenSource();
        _download = cancel;
        DownloadBar.Value = 0;
        DownloadPanel.Visibility = Visibility.Visible;
        UpdateStatus.Text = "Загрузка обновления…";
        var progress = new Progress<int>(percent =>
        {
            if (_download != cancel) return;
            DownloadBar.Value = percent < 0 ? 100 : percent;
            UpdateStatus.Text = percent < 0 ? "Проверяем установщик…" : $"Загружено {percent}%";
        });
        try { await ClientUpdates.Prepare(item, progress, cancel.Token); }
        finally { _download = null; DownloadPanel.Visibility = Visibility.Collapsed; }
        UpdateStatus.Text = "Установщик проверен и готов к установке.";
    }

    private async void InstallUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_updating || _updates.Available is not { } item || DataContext is not MainViewModel model) return;
        Busy(true);
        try
        {
            await PrepareUpdate(item);
            if (!IsLoaded || !model.CanUpdateClient || _adminPanel?.IsBusy == true)
            {
                UpdateStatus.Text = "Дождитесь завершения текущей операции.";
                return;
            }
            if (_adminPanel?.ConfirmClosing() == false || model.NeedsCloseConfirmation && !await model.ConfirmClosingAsync()) return;
            if (!IsLoaded || !model.CanUpdateClient || _adminPanel?.IsBusy == true || RuleCatalog.Source != _updates.Source) return;
            _startingInstaller = true;
            IsEnabled = false;
            UpdateStatus.Text = "Ожидаем подтверждения Windows…";
            if (await ClientUpdates.StartInstaller(item))
            {
                _forceClose = true;
                Application.Current.Shutdown();
            }
            else UpdateStatus.Text = "Установка отменена. Установщик сохранён.";
        }
        catch (OperationCanceledException) { UpdateStatus.Text = "Загрузка отменена или превышено время ожидания."; }
        catch (Exception error) { UpdateStatus.Text = error.Message; }
        finally
        {
            if (!_forceClose) { IsEnabled = true; _startingInstaller = false; Busy(false); ShowRelease(); }
        }
    }

    private void ShowUpdates_Click(object sender, RoutedEventArgs e)
    {
        SetSection("Preferences");
        ReleasePanel.Visibility = Visibility.Visible;
        UpdatesCard.BringIntoView();
    }

    private async void CheckNow_Click(object sender, RoutedEventArgs e) => await CheckUpdates(true);
    private void CancelDownload_Click(object sender, RoutedEventArgs e) => _download?.Cancel();

    private void Later_Click(object sender, RoutedEventArgs e)
    {
        ReleasePanel.Visibility = Visibility.Collapsed;
        UpdateStatus.Text = "Обновление отложено.";
    }

    private void SkipUpdate_Click(object sender, RoutedEventArgs e)
    {
        _updates.Skip = _updates.Available?.Version ?? "";
        _updates.Available = null;
        SaveUpdates(sender, e);
        ShowRelease();
        UpdateStatus.Text = $"Версия {_updates.Skip} пропущена.";
    }
}
