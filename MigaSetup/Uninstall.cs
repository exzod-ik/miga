using System;
using System.Drawing;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows.Forms;
using WixToolset.BootstrapperApplicationApi;

internal sealed partial class Wizard
{
    private void RemoveSupersededBundle()
    {
        using (var window = new Form())
        using (var context = new ApplicationContext())
        {
            var parent = window.Handle;
            bool replaced = false, newer = false;
            Action<int> finish = status => { exitCode = status; context.ExitThread(); };
            DetectRelatedMsiPackage += (s, e) =>
            {
                if (e.PackageId == "Client" && e.PerMachine && e.Operation == RelatedOperation.Downgrade)
                    newer = true;
            };
            DetectPackageComplete += (s, e) =>
            {
                if (e.PackageId == "Client" && e.Status >= 0)
                    replaced = e.State == PackageState.Absent || e.State == PackageState.Obsolete || e.State == PackageState.Superseded;
            };
            DetectComplete += (s, e) => window.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0 || !replaced || !newer) finish(e.Status < 0 ? e.Status : 1638);
                else engine.Plan(LaunchAction.Uninstall, BundleScope.PerMachine);
            }));
            PlanPackageBegin += (s, e) => e.State = RequestState.None;
            PlanComplete += (s, e) => window.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0) finish(e.Status);
                else engine.Apply(parent);
            }));
            ApplyComplete += (s, e) =>
            {
                e.Action = BOOTSTRAPPER_APPLYCOMPLETE_ACTION.None;
                window.BeginInvoke(new Action(() => finish(e.Status)));
            };
            engine.Detect(parent);
            Application.Run(context);
        }
    }

    private void Uninstall()
    {
        using (var form = new Form
        {
            Text = "Удаление M.I.G.A.",
            StartPosition = FormStartPosition.CenterScreen,
            ClientSize = new Size(620, 270),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            Font = SystemFonts.MessageBoxFont,
            BackColor = Color.White
        })
        {
            var info = new Label
            {
                Bounds = new Rectangle(20, 16, 580, 40),
                Text = "Будут остановлены и удалены клиент и служба M.I.G.A. По умолчанию WinpkFilter останется в системе."
            };
            var inventory = new CheckBox
            {
                Bounds = new Rectangle(20, 58, 580, 48),
                Text = "Я проверил установленные программы и службы. Других потребителей WinpkFilter нет.",
                Visible = false
            };
            var driver = new CheckBox { Bounds = new Rectangle(20, 110, 580, 28), Text = "Удалить драйвер WinpkFilter", Enabled = false };
            var status = new Label { Bounds = new Rectangle(20, 150, 580, 60), Text = "Проверка системы…" };
            var remove = new Button { Bounds = new Rectangle(330, 216, 130, 34), Text = "Удалить", Enabled = false };
            var cancel = new Button { Bounds = new Rectangle(470, 216, 130, 34), Text = "Отмена" };
            form.Controls.AddRange(new Control[] { info, inventory, driver, status, remove, cancel });
            form.CancelButton = cancel;
            bool applying = false;
            bool installed = false;
            bool package = false;
            bool selected = false;
            string owner = null;
            string bundle = null;
            var audit = new Stopwatch();
            inventory.CheckedChanged += (s, e) =>
            {
                driver.Checked = false;
                driver.Enabled = inventory.Checked && DriverRemoval.Check(owner, bundle) == RemovalRestriction.None;
                if (driver.Enabled) audit.Restart();
                else if (inventory.Checked)
                {
                    inventory.Checked = false;
                    status.Text = "Состояние драйвера изменилось. WinpkFilter будет сохранён.";
                }
            };
            Action<int, string> finish = (code, message) =>
            {
                exitCode = code;
                applying = false;
                status.Text = message;
                cancel.Text = "Закрыть";
                cancel.Enabled = true;
            };
            cancel.Click += (s, e) => form.Close();
            form.FormClosing += (s, e) => e.Cancel = applying;
            form.Shown += (s, e) =>
            {
                engine.CloseSplashScreen();
                engine.Detect(form.Handle);
            };
            DetectPackageComplete += (s, e) =>
            {
                if (e.PackageId == "Driver") package = e.State == PackageState.Present;
                if (e.PackageId == "Client") installed = e.State == PackageState.Present;
            };
            DetectComplete += (s, e) => form.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0 || !installed)
                {
                    finish(e.Status < 0 ? e.Status : 1605, "Не удалось подтвердить установку этой версии M.I.G.A.");
                    return;
                }
                bundle = engine.GetVariableString("WixBundleProviderKey");
                owner = package ? engine.GetVariableString("DriverOwner") : null;
                switch (DriverRemoval.Check(owner, bundle))
                {
                    case RemovalRestriction.External:
                        status.Text = "WinpkFilter установлен другой программой. Драйвер будет сохранён.";
                        break;
                    case RemovalRestriction.Shared:
                        status.Text = "Обнаружены зависимости, правила или активные привязки WinpkFilter. Драйвер будет сохранён.";
                        break;
                    case RemovalRestriction.None:
                        inventory.Visible = DriverRemoval.Administrator();
                        status.Text = inventory.Visible
                            ? "Правил, активных привязок и зависимых служб не обнаружено. Для удаления драйвера подтвердите проверку программ и служб. Подтверждение действует 5 минут."
                            : "Для проверки других потребителей запустите мастер удаления от имени администратора.";
                        break;
                    default:
                        status.Text = "Не удалось подтвердить принадлежность или проверить использование WinpkFilter. Драйвер будет сохранён.";
                        break;
                }
                remove.Enabled = true;
            }));
            remove.Click += (s, e) =>
            {
                if (!remove.Enabled) return;
                selected = DriverCompatibility.CanRemove(driver.Checked, package && owner != null,
                    inventory.Checked && driver.Enabled && audit.Elapsed.TotalMinutes < 5 &&
                    DriverRemoval.Check(owner, bundle) == RemovalRestriction.None);
                if (driver.Checked && !selected)
                {
                    inventory.Checked = false;
                    status.Text = "Проверка устарела. Повторите её или удалите только M.I.G.A.";
                    return;
                }
                applying = true;
                inventory.Enabled = false;
                driver.Enabled = remove.Enabled = cancel.Enabled = false;
                status.Text = "Удаление M.I.G.A.…";
                engine.Plan(LaunchAction.Uninstall, BundleScope.PerMachine);
            };
            PlanPackageBegin += (s, e) =>
            {
                if (e.PackageId == "Driver") e.State = RequestState.None;
            };
            PlanComplete += (s, e) => form.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0) finish(e.Status, "Не удалось подготовить удаление.");
                else engine.Apply(form.Handle);
            }));
            ApplyComplete += (s, e) =>
            {
                e.Action = BOOTSTRAPPER_APPLYCOMPLETE_ACTION.None;
                form.BeginInvoke(new Action(async () =>
                {
                    if (e.Status < 0) finish(e.Status, $"Ошибка удаления M.I.G.A. 0x{e.Status:X8}.");
                    else if (e.Restart != ApplyRestart.None) finish(3010, "Перезагрузите Windows. WinpkFilter сохранён.");
                    else if (ServiceExists("MigaClient")) finish(1603, "Не удалось подтвердить удаление службы M.I.G.A.");
                    else if (!selected) finish(0, "M.I.G.A. удалена. WinpkFilter сохранён.");
                    else
                    {
                        status.Text = "Проверка и удаление WinpkFilter…";
                        int code = await Task.Run(() => DriverRemoval.Remove(owner, audit));
                        if (code == 3010) finish(3010, "Удаление завершено. Перезагрузите Windows.");
                        else if (code == 0 && !ServiceExists("ndisrd")) finish(0, "M.I.G.A. и WinpkFilter удалены. Пакет может остаться в хранилище Windows. Для переустановки запустите мастер от имени администратора.");
                        else finish(code == 0 ? 1603 : code, $"M.I.G.A. удалена. Удаление WinpkFilter не подтверждено. Код {code}.");
                    }
                }));
            };
            Application.Run(form);
        }
    }
}
