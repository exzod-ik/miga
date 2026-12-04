using System.IO;
using System.Windows;
using MIGA_Agent.Services;

namespace MIGA_Agent;

public partial class AdminApp : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var notifications = new NotificationCenter();
        var dialogs = new DialogService(notifications);
        var panel = new AdminPanel(dialogs, notifications, async invitation =>
        {
            await InvitationHandoff.SendAsync(invitation);
            return true;
        });
        var window = new Window { Title = "MIGA Admin", Width = 980, Height = 540, MinWidth = 770, MinHeight = 490, Content = panel };
        bool closing = false;
        window.Loaded += async (_, _) => await panel.ActivateAsync();
        window.Closing += async (_, args) =>
        {
            if (panel.IsBusy || closing) { args.Cancel = true; return; }
            if (!panel.HasPendingChanges) return;
            args.Cancel = true;
            closing = true;
            panel.IsEnabled = false;
            try { await panel.SaveAsync(); _ = window.Dispatcher.BeginInvoke(new Action(window.Close)); }
            catch { dialogs.ShowError("Не удалось сохранить список VPS."); }
            finally { closing = false; panel.IsEnabled = true; }
        };
        window.Closed += (_, _) => panel.Dispose();
        window.Show();
    }
}
