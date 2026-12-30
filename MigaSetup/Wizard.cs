using System;
using System.Linq;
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
        if (command.Display != Display.Full || (command.Action != LaunchAction.Install && command.Action != LaunchAction.Modify))
        {
            engine.Quit(1602);
            return;
        }

        Application.EnableVisualStyles();
        string version = DisplayVersion(engine.GetVariableVersion("WixBundleVersion").ToString());
        bool fromApp = (command.CommandLine ?? "").Split(' ').Contains("-migaUpdate");
        using (var form = new SetupWindow(version, fromApp, engine.GetVariableString("WixBundleLog")))
        {
            string blocked = null, previousClient = null, previousVersion = null, diagnostic = null;
            ClientSnapshot before = null;
            Version existingDriver = null;
            bool driverUnavailable = false;
            Action<int, string> finish = (code, message) =>
            {
                exitCode = code;
                form.Finish(code, message, diagnostic);
            };
            Action<int> fail = code =>
            {
                string reason;
                switch (code & 0xffff)
                {
                    case 112: case 39: reason = "Недостаточно свободного места. Освободите место на диске и повторите установку."; break;
                    case 5: case 740: reason = "Нет доступа к файлам. Проверьте права на папку установки и повторите попытку."; break;
                    case 1223: case 1602: reason = "Установка прервана. Запустите мастер повторно и подтвердите запрос Windows."; break;
                    case 1618: reason = "Windows устанавливает другую программу. Дождитесь завершения и повторите попытку."; break;
                    case 32: reason = "Файлы заняты. Закройте M.I.G.A. и повторите попытку."; break;
                    default: reason = "Windows не завершила установку. Повторите попытку. Если ошибка повторится, откройте журнал установки."; break;
                }
                if (before != null)
                    reason += "\r\n\r\n" + (before.Matches()
                        ? "Прежняя версия M.I.G.A. и состояние службы восстановлены."
                        : "Не удалось подтвердить откат M.I.G.A. Проверьте клиент и службу MigaClient перед подключением.");
                finish(code, reason);
            };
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
                        blocked = blocked ?? "Не удалось определить версию WinpkFilter. Проверьте установку драйвера в приложениях Windows.";
                }
                else if (e.State != PackageState.Absent && blocked == null)
                    blocked = e.State == PackageState.Present
                        ? $"M.I.G.A. {version} уже установлена. Повторная установка не требуется."
                        : "Обнаружена другая установка M.I.G.A. Проверьте версию клиента в приложениях Windows.";
            };
            DetectRelatedMsiPackage += (s, e) =>
            {
                if (e.PackageId == "Driver" && e.PerMachine && existingDriver == null &&
                    Version.TryParse(e.Version, out var driverVersion) && driverVersion >= DriverCompatibility.Bundled)
                    existingDriver = driverVersion;
                else if (e.PackageId == "Client" && e.PerMachine && e.Operation == RelatedOperation.MajorUpgrade && previousClient == null)
                {
                    previousClient = e.ProductCode;
                    previousVersion = DisplayVersion(e.Version);
                    if (previousVersion == version)
                        blocked = $"M.I.G.A. {version} уже установлена. Повторная установка не требуется.";
                }
                else if (e.PackageId == "Client" && e.Operation == RelatedOperation.Downgrade)
                    blocked = $"Установлена M.I.G.A. {DisplayVersion(e.Version)}. Версию {version} нельзя установить поверх более новой. Используйте установленную версию.";
                else if (blocked == null)
                    blocked = e.PackageId == "Driver"
                        ? $"Нельзя использовать установленный WinpkFilter {e.Version}. Нужна одна совместимая версия от {DriverCompatibility.Bundled} для всех пользователей."
                        : "Нельзя обновить M.I.G.A. Проверьте, что клиент установлен один раз для всех пользователей.";
            };
            DetectComplete += (s, e) =>
            {
                if (!form.IsHandleCreated) return;
                form.BeginInvoke(new Action(() => ShowDetected(e.Status)));
            };
            void ShowDetected(int status)
            {
                if (status < 0) fail(status);
                else if (blocked != null) finish(1638, blocked);
                else if (command.Action == LaunchAction.Modify)
                    finish(1638, $"M.I.G.A. {version} уже установлена. Повторная установка не требуется.");
                else if (ServiceExists("MigaClient") != (previousClient != null))
                    finish(1638, previousClient != null
                        ? "Клиент M.I.G.A. установлен, но служба MigaClient отсутствует. Восстановите установленную версию."
                        : "Служба MigaClient найдена, но Windows не видит установленный клиент. Восстановите прежнюю установку M.I.G.A.");
                else if (!DriverProbe.Matches(existingDriver))
                    finish(1638, "Не удалось подтвердить совместимость WinpkFilter. Проверьте версию и файлы драйвера, затем повторите установку.");
                else
                {
                    form.Begin(previousVersion);
                }
            }
            form.Install += () =>
            {
                if (!DriverProbe.Matches(existingDriver))
                {
                    finish(1638, "Состояние WinpkFilter изменилось. Запустите мастер заново.");
                    return;
                }
                if (previousClient != null && (before = ClientSnapshot.Capture(previousClient, out var problem)) == null)
                {
                    finish(1638, problem);
                    return;
                }
                if (previousClient == null)
                    engine.SetVariableString("ClientFolder", form.Destination, false);
                bool desktop = previousClient == null ? form.CreateShortcut :
                    File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "MIGA.lnk"));
                engine.SetVariableString("DesktopChoice", desktop ? "1" : "0", false);
                engine.SetVariableString("DriverOwner", existingDriver == null ? "unknown" : "external", false);
                engine.Plan(LaunchAction.Install, BundleScope.PerMachine);
            };
            PlanPackageBegin += (s, e) =>
            {
                if (e.PackageId == "Driver" && existingDriver != null) e.State = RequestState.None;
            };
            ExecutePackageBegin += (s, e) =>
            {
                string activity = !e.ShouldExecute ? "Отмена изменений…" :
                    e.PackageId == "Driver" ? "Установка сетевого драйвера…" :
                    previousClient == null ? "Установка программы…" : "Обновление программы…";
                form.BeginInvoke(new Action(() => form.Report(activity, null)));
                if (!e.ShouldExecute) return;
                if (e.PackageId == "Driver" ? !DriverProbe.Matches(null, true)
                    : !DriverProbe.Matches(existingDriver ?? DriverCompatibility.Bundled))
                    e.Cancel = driverUnavailable = true;
            };
            ExecutePackageComplete += (s, e) =>
            {
                if (e.Status < 0) diagnostic = $"{e.PackageId} · 0x{e.Status:X8}";
                if (e.PackageId == "Driver" && e.Status >= 0 && existingDriver == null)
                    engine.SetVariableString("DriverOwner", DriverRemoval.Identity() ?? "unknown", false);
            };
            PlanComplete += (s, e) => form.BeginInvoke(new Action(() =>
            {
                if (e.Status < 0) fail(e.Status);
                else engine.Apply(form.Handle);
            }));
            Progress += (s, e) => form.BeginInvoke(new Action(() =>
                form.Report(null, e.OverallPercentage)));
            ApplyComplete += (s, e) =>
            {
                e.Action = BOOTSTRAPPER_APPLYCOMPLETE_ACTION.None;
                form.BeginInvoke(new Action(() =>
                {
                    if (driverUnavailable)
                        finish(1638, "WinpkFilter недоступен или изменился. Клиент не заменён. Проверьте драйвер и перезагрузите Windows.");
                    else if (e.Status < 0) fail(e.Status);
                    else finish(e.Restart != ApplyRestart.None ? 3010 : 0, null);
                }));
            };
            Application.Run(form);
            if (form.LaunchClient)
                form.RunProgram(before?.GuiPath ?? Path.Combine(form.Destination, "MIGA.exe"), "");
        }
        engine.Quit(exitCode);
    }

    private static bool ServiceExists(string name)
    {
        using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name))
            return key != null;
    }

    private static string DisplayVersion(string value)
    {
        return Version.TryParse(value, out var parsed) && parsed.Build >= 0 && parsed.Revision <= 0
            ? parsed.ToString(3) : value;
    }
}
