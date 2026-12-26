using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using WixToolset.BootstrapperApplicationApi;

internal sealed class Wizard : BootstrapperApplication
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
            ClientSize = new Size(740, 540),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            Font = SystemFonts.MessageBoxFont,
            BackColor = Color.White
        })
        {
            var miga = AddLicense(form, 16, "License.rtf", "Я принимаю лицензию M.I.G.A.");
            var driver = AddLicense(form, 224, "WinpkFilter.rtf", "Я принимаю лицензию WinpkFilter 3.6.2.1");
            var status = new Label { Bounds = new Rectangle(20, 432, 700, 42), Text = "Проверка системы…" };
            var install = new Button { Bounds = new Rectangle(448, 486, 136, 34), Text = "Установить", Enabled = false };
            var cancel = new Button { Bounds = new Rectangle(594, 486, 126, 34), Text = "Отмена" };
            form.Controls.AddRange(new Control[] { status, install, cancel });
            form.CancelButton = cancel;
            bool ready = false;
            bool applying = false;
            bool clean = true;
            Action update = () => install.Enabled = ready && miga.Checked && driver.Checked;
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
                if (e.State != PackageState.Absent) clean = false;
            };
            DetectRelatedMsiPackage += (s, e) => clean = false;
            DetectComplete += (s, e) => form.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0) fail(e.Status);
                else if (!clean || ServiceExists("ndisrd") || ServiceExists("MigaClient"))
                    finish(1638, "Обнаружена существующая установка. Этот комплект предназначен для чистой системы.");
                else
                {
                    ready = true;
                    status.Text = "Для установки клиента и драйвера примите обе лицензии. Может потребоваться перезагрузка.";
                    update();
                }
            }));
            install.Click += (s, e) =>
            {
                if (!ready || !miga.Checked || !driver.Checked) return;
                ready = false;
                applying = true;
                miga.Enabled = driver.Enabled = cancel.Enabled = install.Enabled = false;
                status.Text = "Подготовка к установке…";
                engine.Plan(LaunchAction.Install, BundleScope.PerMachine);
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
                    if (e.Status < 0) fail(e.Status);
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
