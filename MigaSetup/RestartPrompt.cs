using System.Drawing;
using System.Windows.Forms;

internal sealed class RestartPrompt : Form
{
    private RestartPrompt()
    {
        SuspendLayout();
        Text = "Необходимо перезагрузить компьютер";
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(514, 188);
        MinimizeBox = MaximizeBox = ShowInTaskbar = false;
        BackColor = Color.White;
        Icon = SystemIcons.Warning;
        var now = new Button { Bounds = new Rectangle(73, 128, 203, 38), Text = "Перезагрузить сейчас", DialogResult = DialogResult.Yes };
        var later = new Button { Bounds = new Rectangle(286, 128, 206, 38), Text = "Перезагрузить позже", DialogResult = DialogResult.Cancel };
        Controls.AddRange(new Control[] {
            new Label { Bounds = new Rectangle(23, 22, 465, 96), Text = "Для корректной работы M.I.G.A. перезагрузите компьютер.\r\n\r\nСохраните открытые документы перед перезагрузкой." },
            later, now
        });
        AcceptButton = CancelButton = later;
        ActiveControl = later;
        ResumeLayout();
    }

    internal static bool Ask(Form owner)
    {
        using (var prompt = new RestartPrompt()) return prompt.ShowDialog(owner) == DialogResult.Yes;
    }
}
