using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Windows.Forms;
using Microsoft.Win32;

internal sealed class SetupWindow : Form
{
    private enum Page { Welcome, Client, Driver, Settings, Confirm, Work, Result }
    private readonly List<Page> pages = new List<Page>();
    private readonly Label heading, step, message, details, percent, versionNames, versionNumbers;
    private readonly PictureBox logo;
    private readonly Button next, back, cancel, browse, expand, log;
    private readonly CheckBox acceptClient, acceptDriver, desktop, launch;
    private readonly RichTextBox license;
    private readonly TextBox folder;
    private readonly ProgressBar progress;
    private readonly string version, logPath;
    private readonly bool fromApp;
    private string previous, errorDetails;
    private int index;
    private bool finished, applying, successful;
    private readonly Agreement client = new Agreement("License.rtf");
    private readonly Agreement driver = new Agreement("WinpkFilter.rtf");
    internal event Action Install;
    internal string Destination { get; private set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "M.I.G.A");
    internal bool CreateShortcut => desktop.Checked;
    internal bool LaunchClient { get; private set; }
    private bool Updating => previous != null;
    private string Operation => Updating ? "Обновление" : "Установка";

    private sealed class Agreement
    {
        private const string Key = @"Software\MIGA\Setup\Agreements";
        private readonly string file, digest;
        public readonly string PathName;
        public Agreement(string file)
        {
            this.file = file;
            PathName = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, file);
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(PathName))
                digest = Convert.ToBase64String(sha.ComputeHash(stream));
        }
        public bool Accepted()
        {
            try { using (var key = Registry.CurrentUser.OpenSubKey(Key)) return digest == key?.GetValue(file) as string; }
            catch (Exception) { return false; }
        }
        public void Remember()
        {
            try { using (var key = Registry.CurrentUser.CreateSubKey(Key)) key.SetValue(file, digest); }
            catch (Exception) { }
        }
    }

    private T Place<T>(T control, int x, int y, int w, int h) where T : Control
    {
        control.Bounds = new Rectangle(x, y, w, h);
        Controls.Add(control);
        return control;
    }
    private Button MakeButton(string caption, int x, int y, int width, bool primary = false)
    {
        var button = Place(new Button {
            Text = caption, FlatStyle = FlatStyle.Flat,
            BackColor = primary ? Color.FromArgb(0, 103, 184) : Color.White,
            ForeColor = primary ? Color.White : ForeColor
        }, x, y, width, 36);
        button.FlatAppearance.BorderColor = primary ? button.BackColor : Color.Gainsboro;
        return button;
    }

    public SetupWindow(string version, bool fromApp, string logPath)
    {
        this.version = version;
        this.fromApp = fromApp;
        this.logPath = logPath;
        SuspendLayout();
        Text = "Установка M.I.G.A.";
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        Font = new Font("Segoe UI", 10);
        BackColor = Color.White;
        ForeColor = Color.FromArgb(26, 29, 34);
        ClientSize = new Size(704, 458);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Icon = Icon.ExtractAssociatedIcon(typeof(SetupWindow).Assembly.Location);
        logo = Place(new PictureBox { SizeMode = PictureBoxSizeMode.Zoom }, 38, 91, 184, 184);
        using (var stream = typeof(SetupWindow).Assembly.GetManifestResourceStream("MigaLogo.png"))
        using (var image = Image.FromStream(stream))
            logo.Image = new Bitmap(image);
        heading = Place(new Label { Font = new Font("Segoe UI Semibold", 17), UseMnemonic = false }, 30, 26, 534, 43);
        versionNames = Place(new Label { Text = "Установленная версия\r\nНовая версия" }, 253, 144, 196, 56);
        versionNumbers = Place(new Label { Font = new Font("Segoe UI Semibold", 10) }, 451, 144, 218, 56);
        step = Place(new Label { ForeColor = Color.DimGray, TextAlign = ContentAlignment.MiddleRight }, 574, 27, 98, 34);
        message = Place(new Label { UseMnemonic = false }, 32, 80, 640, 135);
        license = Place(new RichTextBox { ReadOnly = true, DetectUrls = false, BackColor = Color.White,
            BorderStyle = BorderStyle.FixedSingle, ScrollBars = RichTextBoxScrollBars.ForcedVertical }, 34, 108, 636, 216);
        acceptClient = Place(new CheckBox { Text = "Я принимаю условия лицензии M.I.G.A." }, 34, 332, 640, 36);
        acceptDriver = Place(new CheckBox { Text = "Я принимаю условия лицензии WinpkFilter" }, 34, 332, 640, 36);
        folder = Place(new TextBox { ReadOnly = true, BackColor = Color.White,
            Text = Destination }, 34, 123, 520, 32);
        browse = MakeButton("Обзор…", 564, 117, 106);
        desktop = Place(new CheckBox { Text = "Создать ярлык на рабочем столе", Checked = true }, 34, 175, 620, 36);
        launch = Place(new CheckBox { Text = "Запустить M.I.G.A.", Checked = true }, 34, 145, 600, 36);
        progress = Place(new ProgressBar { Style = ProgressBarStyle.Marquee }, 34, 184, 636, 10);
        percent = Place(new Label { TextAlign = ContentAlignment.TopRight }, 584, 147, 86, 30);
        expand = MakeButton("Технические подробности", 34, 235, 228);
        details = Place(new Label { ForeColor = Color.DimGray }, 32, 284, 630, 85);
        log = MakeButton("Открыть журнал", 24, 402, 154);
        back = MakeButton("Назад", 304, 402, 116);
        next = MakeButton("Далее", 430, 402, 122, true);
        cancel = MakeButton("Отмена", 562, 402, 118);
        AcceptButton = next;
        CancelButton = cancel;
        cancel.Click += (s, e) => Close();
        back.Click += (s, e) => { index--; ShowPage(); };
        next.Click += (s, e) => Advance();
        acceptClient.CheckedChanged += (s, e) => next.Enabled = acceptClient.Checked;
        acceptDriver.CheckedChanged += (s, e) => next.Enabled = acceptDriver.Checked;
        browse.Click += (s, e) => ChooseFolder();
        expand.Click += (s, e) => {
            details.Visible = !details.Visible;
            details.Text = errorDetails;
            expand.Text = details.Visible ? "Скрыть подробности" : "Технические подробности";
        };
        log.Click += (s, e) => RunProgram(Path.Combine(Environment.SystemDirectory, "notepad.exe"), "\"" + logPath + "\"");
        FormClosing += (s, e) => {
            LaunchClient = successful && !fromApp && launch.Checked;
            if (applying) e.Cancel = true;
            else if (!finished && e.CloseReason == CloseReason.UserClosing)
                e.Cancel = MessageBox.Show(this, Updating ? "Прервать обновление M.I.G.A.?" : "Прервать установку M.I.G.A.?",
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes;
        };
        ResetView();
        heading.Text = "Проверка системы…";
        next.Visible = false;
        ResumeLayout();
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        base.OnPaintBackground(e);
        int top = ClientSize.Height * 382 / 458;
        using (var fill = new SolidBrush(Color.FromArgb(243, 245, 248)))
            e.Graphics.FillRectangle(fill, 0, top, ClientSize.Width, ClientSize.Height - top);
        e.Graphics.DrawLine(Pens.Gainsboro, 0, top, ClientSize.Width, top);
    }

    private void ChooseFolder()
    {
        using (var picker = new FolderBrowserDialog { Description = "Выберите папку установки M.I.G.A.", SelectedPath = Destination })
        {
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            var path = picker.SelectedPath;
            if (path.StartsWith(@"\\") || path.Length > 180 || path == Path.GetPathRoot(path) ||
                new DriveInfo(path).DriveType != DriveType.Fixed)
            {
                MessageBox.Show(this, "Выберите папку на локальном диске с длиной пути до 180 символов.", Text);
                return;
            }
            Destination = path;
            folder.Text = Destination;
        }
    }

    internal void Begin(string installed)
    {
        previous = installed;
        Text = Operation + " M.I.G.A.";
        pages.Add(Page.Welcome);
        if (!Updating || !client.Accepted()) pages.Add(Page.Client);
        if (!Updating || !driver.Accepted()) pages.Add(Page.Driver);
        if (!Updating) pages.Add(Page.Settings);
        if (pages.Count > 1) pages.Add(Page.Confirm);
        pages.Add(Page.Work);
        pages.Add(Page.Result);
        ShowPage();
    }

    private void ResetView()
    {
        foreach (Control c in Controls) c.Visible = false;
        heading.Visible = message.Visible = next.Visible = cancel.Visible = true;
        next.Enabled = true;
        message.Text = "";
        float scale = ClientSize.Width / 704f;
        heading.Bounds = Rectangle.Round(new RectangleF(30 * scale, 26 * scale, 534 * scale, 43 * scale));
        message.Bounds = Rectangle.Round(new RectangleF(32 * scale, 80 * scale, 640 * scale, 143 * scale));
    }

    private void ShowPage()
    {
        SuspendLayout();
        ResetView();
        Page page = pages[index];
        step.Visible = true;
        step.Text = $"Шаг {index + 1} из {pages.Count}";
        back.Visible = index > 0 && page < Page.Work;
        next.Text = index == pages.Count - 3 ? (Updating ? "Обновить" : "Установить") : "Далее";
        float scale = ClientSize.Width / 704f;
        switch (page)
        {
            case Page.Welcome:
                logo.Visible = true;
                heading.Bounds = Rectangle.Round(new RectangleF(251 * scale, (Updating ? 91 : 112) * scale, 430 * scale, 47 * scale));
                message.Bounds = Rectangle.Round(new RectangleF(253 * scale, (Updating ? 210 : 165) * scale, 410 * scale, 140 * scale));
                heading.Text = Text;
                versionNames.Visible = versionNumbers.Visible = Updating;
                versionNumbers.Text = $"{previous}\r\n{version}";
                message.Text = Updating
                    ? (pages.Count == 3 ? "Нажмите «Обновить», чтобы начать обновление." : "Нажмите «Далее», чтобы ознакомиться с условиями лицензии.")
                    : $"Мастер установит M.I.G.A. версии {version} на ваш компьютер.\r\n\r\nЧтобы продолжить, нажмите «Далее».";
                break;
            case Page.Client:
            case Page.Driver:
                bool isDriver = page == Page.Driver;
                heading.Text = isDriver ? "Лицензия WinpkFilter" : "Лицензия M.I.G.A.";
                message.Top = (int)(69 * scale);
                message.Height = (int)(32 * scale);
                message.Text = isDriver ? "Сетевой драйвер WinpkFilter необходим для работы M.I.G.A." : "Ознакомьтесь с условиями использования программы.";
                license.LoadFile((isDriver ? driver : client).PathName);
                license.Visible = true;
                var check = isDriver ? acceptDriver : acceptClient;
                check.Visible = true;
                next.Enabled = check.Checked;
                break;
            case Page.Settings:
                heading.Text = "Параметры установки";
                message.Text = "Папка установки";
                message.Height = (int)(32 * scale);
                folder.Visible = browse.Visible = desktop.Visible = true;
                break;
            case Page.Confirm:
                heading.Text = Updating ? "Всё готово к обновлению" : "Всё готово к установке";
                message.Height = (int)(274 * scale);
                message.Text = Updating ? $"M.I.G.A.   {previous} → {version}" :
                    $"M.I.G.A. {version}\r\n\r\nПапка установки\r\n{Destination}\r\n\r\n" +
                    (desktop.Checked ? "Создать ярлык на рабочем столе" : "Без ярлыка на рабочем столе");
                break;
            case Page.Work:
                applying = true;
                heading.Text = Text;
                message.Bounds = Rectangle.Round(new RectangleF(32 * scale, 147 * scale, 540 * scale, 32 * scale));
                message.Text = "Подготовка…";
                next.Visible = cancel.Enabled = false;
                progress.Visible = percent.Visible = true;
                break;
        }
        ResumeLayout();
        if (next.Enabled && next.Visible) next.Focus();
    }

    private void Advance()
    {
        if (finished) { Close(); return; }
        if (applying || !next.Enabled || pages.Count == 0) return;
        index++;
        ShowPage();
        if (applying) Install();
    }

    internal void Report(string activity, int? value)
    {
        if (!applying) return;
        if (activity != null) message.Text = activity;
        if (!value.HasValue) return;
        progress.Style = ProgressBarStyle.Continuous;
        progress.Value = Math.Max(0, Math.Min(100, value.Value));
        percent.Text = progress.Value + "%";
    }

    internal void Finish(int code, string reason, string diagnostic)
    {
        applying = false;
        finished = true;
        ResetView();
        if (pages.Count > 0)
        {
            step.Visible = true;
            step.Text = $"Шаг {pages.Count} из {pages.Count}";
        }
        cancel.Visible = false;
        next.Left = cancel.Right - next.Width;
        CancelButton = next;
        next.DialogResult = DialogResult.None;
        if (code != 0 && code != 3010)
        {
            heading.Text = code == 1638 ? "Установка недоступна" : Updating ? "Не удалось обновить M.I.G.A." : "Не удалось установить M.I.G.A.";
            message.Text = reason;
            next.Text = "Закрыть";
            errorDetails = $"Код ошибки 0x{code:X8}\r\n{diagnostic}";
            expand.Visible = code != 1638 || !string.IsNullOrEmpty(diagnostic);
            log.Visible = expand.Visible && File.Exists(logPath);
            return;
        }
        if (acceptClient.Checked) client.Remember();
        if (acceptDriver.Checked) driver.Remember();
        heading.Text = Updating ? "Обновление завершено" : "Установка завершена";
        message.Height = (int)(58 * ClientSize.Width / 704f);
        message.Text = $"M.I.G.A. {version} успешно " + (Updating ? "обновлена." : "установлена.");
        next.Text = "Готово";
        successful = code == 0;
        if (successful)
        {
            launch.Visible = !fromApp;
            if (fromApp) message.Text += "\r\nПосле закрытия мастера откроется M.I.G.A.";
        }
        else
        {
            Refresh();
            if (RestartPrompt.Ask(this))
                RunProgram(Path.Combine(Environment.SystemDirectory, "shutdown.exe"), "/r /t 0");
            Close();
        }
    }

    internal void RunProgram(string path, string args)
    {
        try { Process.Start(new ProcessStartInfo(path, args) { UseShellExecute = false, CreateNoWindow = true }); }
        catch (Exception ex) { MessageBox.Show("Не удалось запустить " + Path.GetFileName(path) + ". " + ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
    }
}
