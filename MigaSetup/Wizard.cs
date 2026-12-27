using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using WixToolset.BootstrapperApplicationApi;

internal sealed partial class Wizard : BootstrapperApplication
{
    private IBootstrapperCommand command;
    private int exitCode = 1602;

    private static void Main() => ManagedBootstrapperApplication.Run(new Wizard());

    protected override void OnCreate(CreateEventArgs args)
    {
        base.OnCreate(args);
        command = args.Command;
    }

    protected override void Run()
    {
        if (command.Relation == RelationType.Upgrade && command.Action == LaunchAction.Uninstall &&
            (command.Display == Display.Embedded || command.Display == Display.None))
        {
            RemoveSupersededBundle();
            engine.Quit(exitCode);
            return;
        }
        if (command.Display == Display.Full && command.Action == LaunchAction.Uninstall)
        {
            Application.EnableVisualStyles();
            Uninstall();
            engine.Quit(exitCode);
            return;
        }
        if (command.Display != Display.Full || command.Action != LaunchAction.Install)
        {
            engine.Quit(1602);
            return;
        }

        Application.EnableVisualStyles();
        using (var form = new Form
        {
            Text = "Установка M.I.G.A.",
            StartPosition = FormStartPosition.CenterScreen,
            ClientSize = new Size(740, 580),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            Font = SystemFonts.MessageBoxFont,
            BackColor = Color.White
        })
        {
            var miga = AddLicense(form, 16, "License.rtf", "Я принимаю лицензию M.I.G.A.");
            var driver = AddLicense(form, 224, "WinpkFilter.rtf", "Я принимаю лицензию WinpkFilter 3.6.2.1");
            var reuse = new CheckBox
            {
                Bounds = new Rectangle(20, 432, 700, 28),
                Text = "Я согласен использовать установленный WinpkFilter без его замены",
                Visible = false
            };
            var status = new Label { Bounds = new Rectangle(20, 472, 700, 42), Text = "Проверка системы…" };
            var install = new Button { Bounds = new Rectangle(448, 526, 136, 34), Text = "Установить", Enabled = false };
            var cancel = new Button { Bounds = new Rectangle(594, 526, 126, 34), Text = "Отмена" };
            form.Controls.AddRange(new Control[] { reuse, status, install, cancel });
            form.CancelButton = cancel;
            bool ready = false;
            bool applying = false;
            bool supported = true;
            string previousClient = null;
            ClientSnapshot before = null;
            Version existingDriver = null;
            bool driverUnavailable = false;
            Action update = () => install.Enabled = ready && miga.Checked && driver.Checked &&
                (existingDriver == null || reuse.Checked);
            reuse.CheckedChanged += (s, e) => update();
            Action<int, string> finish = (code, message) =>
            {
                exitCode = code;
                applying = false;
                status.Text = message;
                cancel.Text = "Закрыть";
                cancel.Enabled = true;
            };
            Action<int> fail = code => finish(code, $"Установка не выполнена. Код ошибки 0x{code:X8}.");
            miga.CheckedChanged += (s, e) => update();
            driver.CheckedChanged += (s, e) => update();
            cancel.Click += (s, e) => form.Close();
            form.FormClosing += (s, e) => e.Cancel = applying;
            form.Shown += (s, e) =>
            {
                engine.CloseSplashScreen();
                engine.Detect(form.Handle);
            };
            DetectPackageComplete += (s, e) =>
            {
                if (e.PackageId == "Driver")
                {
                    if (e.State == PackageState.Present && existingDriver == null)
                        existingDriver = DriverCompatibility.Bundled;
                    else if (e.State != PackageState.Absent &&
                        !((e.State == PackageState.Obsolete || e.State == PackageState.Superseded) && existingDriver != null))
                        supported = false;
                }
                else if (e.State != PackageState.Absent) supported = false;
            };
            DetectRelatedMsiPackage += (s, e) =>
            {
                if (e.PackageId == "Driver" && e.PerMachine && existingDriver == null &&
                    Version.TryParse(e.Version, out var version) && version >= DriverCompatibility.Bundled)
                    existingDriver = version;
                else if (e.PackageId == "Client" && e.PerMachine && e.Operation == RelatedOperation.MajorUpgrade && previousClient == null)
                    previousClient = e.ProductCode;
                else supported = false;
            };
            DetectComplete += (s, e) => form.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0) fail(e.Status);
                else if (!supported || ServiceExists("MigaClient") != (previousClient != null))
                    finish(1638, "Нет проверенного пути обновления для установленной версии клиента или драйвера. Изменения не внесены.");
                else if (!DriverProbe.Matches(existingDriver))
                    finish(1638, "Не удалось проверить WinpkFilter. После удаления запустите мастер от имени администратора. Неизвестные файлы драйвера блокируют установку.");
                else
                {
                    reuse.Visible = existingDriver != null;
                    ready = true;
                    status.Text = existingDriver != null
                        ? $"WinpkFilter {existingDriver} может использоваться другими программами. Для продолжения нужны оба согласия с лицензиями и разрешение использовать этот драйвер."
                        : "Для установки клиента и драйвера примите обе лицензии. Может потребоваться перезагрузка.";
                    update();
                }
            }));
            install.Click += (s, e) =>
            {
                if (!install.Enabled) return;
                if (!DriverProbe.Matches(existingDriver))
                {
                    ready = install.Enabled = false;
                    finish(1638, "Состояние WinpkFilter изменилось. Запустите мастер заново.");
                    return;
                }
                if (previousClient != null && (before = ClientSnapshot.Capture(previousClient)) == null)
                {
                    ready = install.Enabled = false;
                    finish(1638, "Не удалось проверить установленный клиент и службу. Обновление отменено.");
                    return;
                }
                ready = false;
                applying = true;
                reuse.Enabled = miga.Enabled = driver.Enabled = cancel.Enabled = install.Enabled = false;
                status.Text = "Подготовка к установке…";
                engine.SetVariableString("DriverOwner", existingDriver == null ? "unknown" : "external", false);
                engine.Plan(LaunchAction.Install, BundleScope.PerMachine);
            };
            PlanPackageBegin += (s, e) =>
            {
                if (e.PackageId == "Driver" && existingDriver != null) e.State = RequestState.None;
            };
            ExecutePackageBegin += (s, e) =>
            {
                if (!e.ShouldExecute) return;
                if (e.PackageId == "Driver" ? !DriverProbe.Matches(null, true)
                    : !DriverProbe.Matches(existingDriver ?? DriverCompatibility.Bundled))
                    e.Cancel = driverUnavailable = true;
            };
            ExecutePackageComplete += (s, e) =>
            {
                if (e.PackageId == "Driver" && e.Status >= 0 && existingDriver == null)
                    engine.SetVariableString("DriverOwner", DriverRemoval.Identity() ?? "unknown", false);
            };
            PlanComplete += (s, e) => form.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0) fail(e.Status);
                else engine.Apply(form.Handle);
            }));
            Progress += (s, e) => form.BeginInvoke(new Action(() =>
                status.Text = $"Установка M.I.G.A. и WinpkFilter… {e.OverallPercentage}%"));
            ApplyComplete += (s, e) =>
            {
                e.Action = BOOTSTRAPPER_APPLYCOMPLETE_ACTION.None;
                form.BeginInvoke(new Action(() =>
                {
                    if (driverUnavailable)
                        finish(1638, "WinpkFilter недоступен или изменился. Клиент не заменён. Проверьте драйвер и перезагрузите Windows.");
                    else if (e.Status < 0 && before != null)
                        finish(e.Status, before.Matches()
                            ? "Установка не выполнена. Прежняя версия M.I.G.A. и состояние службы восстановлены."
                            : "Не удалось подтвердить откат M.I.G.A. Проверьте клиент и службу MigaClient перед подключением.");
                    else if (e.Status < 0) fail(e.Status);
                    else if (e.Restart != ApplyRestart.None) finish(3010, "Установка завершена. Перезагрузите Windows.");
                    else finish(0, "Установка завершена.");
                }));
            };
            Application.Run(form);
        }
        engine.Quit(exitCode);
    }

    private static bool ServiceExists(string name)
    {
        using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name))
            return key != null;
    }

    private static CheckBox AddLicense(Form form, int y, string file, string consent)
    {
        var text = new RichTextBox
        {
            Bounds = new Rectangle(20, y, 700, 166),
            ReadOnly = true,
            DetectUrls = false,
            ScrollBars = RichTextBoxScrollBars.ForcedVertical,
            BackColor = Color.White
        };
        text.LoadFile(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, file));
        var check = new CheckBox { Bounds = new Rectangle(20, y + 172, 700, 28), Text = consent };
        form.Controls.AddRange(new Control[] { text, check });
        return check;
    }
}
