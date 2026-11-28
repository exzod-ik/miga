using Microsoft.Win32;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Services;
using MIGA_Agent.Views.Dialogs;

namespace MIGA_Agent.Views;

public partial class RoutingEditor : UserControl
{
    private MainViewModel? _model;
    private RedirectKind _kind;
    private IReadOnlyList<RedirectItemViewModel> _all = [];
    private RuleRow[] _visible = [];
    private bool _loading;
    private string? _requestedProfile;

    internal IDialogService? Dialogs { get; set; }

    public RoutingEditor() => InitializeComponent();

    private void Editor_DataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_model != null) _model.PropertyChanged -= ModelChanged;
        _model = e.NewValue as MainViewModel;
        if (_model != null) _model.PropertyChanged += ModelChanged;
        RefreshServers();
    }

    private void Editor_VisibilityChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (IsVisible) RefreshServers();
    }

    private void ModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (IsVisible && e.PropertyName == nameof(MainViewModel.SavedClientProfiles)) RefreshServers();
    }

    internal void ShowProfile(string profileKey)
    {
        _requestedProfile = profileKey;
        ResetInput();
        RefreshServers();
    }

    private void RefreshServers()
    {
        if (ServerBox == null || RuleList == null) return;
        var selected = ServerBox.SelectedItem as ServerTabViewModel;
        var servers = _model?.SavedClientProfiles.ToArray() ?? [];
        _loading = true;
        ServerBox.ItemsSource = servers;
        var requested = _requestedProfile is { } key ? servers.FirstOrDefault(server => MainViewModel.RuleProfileKey(server.ToServerEntry()) == key) : null;
        _requestedProfile = null;
        ServerBox.SelectedItem = requested ?? (servers.Contains(selected) ? selected :
            servers.Contains(_model?.HomePrimary) ? _model!.HomePrimary : servers.FirstOrDefault());
        _loading = false;
        RefreshRules();
    }

    private ServerTabViewModel? SelectedServer => ServerBox.SelectedItem as ServerTabViewModel;

    private void ServerBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || RuleList == null) return;
        ResetInput();
        RefreshRules();
    }

    private void Category_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not RadioButton { Tag: string tag } || !Enum.TryParse(tag, out RedirectKind kind) || kind == _kind) return;
        _kind = kind;
        ResetInput();
        RefreshRules();
    }

    private void ResetInput()
    {
        FindRuleBox.Clear();
        AddRuleBox.Clear();
        EditorStatus.Text = "";
    }

    private void RefreshRules()
    {
        var server = SelectedServer;
        _all = server == null ? [] : _model!.GetServerRoutingRules(_kind, server);
        ApplicationTab.Content = $"Приложения ({server?.RedirectProcesses.Count ?? 0})";
        DomainTab.Content = $"Домены ({server?.RedirectDomains.Count ?? 0})";
        AddressTab.Content = $"IP ({server?.RedirectIps.Count ?? 0})";
        EditorFields.IsEnabled = server != null;
        if (server is null) EditorStatus.Text = "Добавьте профиль в разделе «Серверы».";
        BrowseExeButton.Visibility = _kind == RedirectKind.Process ? Visibility.Visible : Visibility.Collapsed;
        PickButton.Content = _kind == RedirectKind.Process ? "Процессы и приложения…" : "Выбрать из назначенных…";
        AddHelp.Text = _kind switch
        {
            RedirectKind.Process => "Введите имя EXE, например browser.exe. Для списка используйте отдельные строки.",
            RedirectKind.Domain => "Домен или поддомены через маску *.example.org. Можно вставить список.",
            _ => "IPv4, CIDR (192.0.2.0/24) или диапазон (192.0.2.1–192.0.2.10). Можно вставить список."
        };
        FilterRules();
    }

    private void FindRuleBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (RuleList != null) FilterRules();
    }

    private void FilterRules()
    {
        var selected = _visible.Where(row => row.Selected).Select(row => row.Item).ToHashSet();
        _visible = _all.Where(item => item.Value.Contains(FindRuleBox.Text.Trim(), StringComparison.OrdinalIgnoreCase))
            .Select(item => new RuleRow(item) { Selected = selected.Contains(item) }).ToArray();
        RuleList.ItemsSource = _visible;
        RefreshControls();
    }

    private void RefreshControls()
    {
        int selected = _visible.Count(row => row.Selected);
        bool filtered = !string.IsNullOrWhiteSpace(FindRuleBox.Text);
        bool all = _visible.Length > 0 && selected == _visible.Length;
        SelectButton.Content = filtered ? all ? "Снять выделение найденных" : "Выбрать найденные" :
            all ? "Снять выделение" : "Выбрать все";
        SelectButton.IsEnabled = _visible.Length != 0;
        EditListButton.IsEnabled = _all.Count != 0;
        DeleteButton.IsEnabled = selected != 0;
        DeleteAllButton.Content = $"Удалить все ({_all.Count})";
        DeleteAllButton.IsEnabled = _all.Count > 0;
        AddButton.IsEnabled = SelectedServer != null && !string.IsNullOrWhiteSpace(AddRuleBox.Text);
        RuleCount.Content = $"Правила · в списке {_visible.Length}, выбрано {selected}";
    }

    private void AddRuleBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (AddButton != null) RefreshControls();
    }

    private void RuleSelected_Click(object sender, RoutedEventArgs e) => RefreshControls();

    private void Select_Click(object sender, RoutedEventArgs e)
    {
        bool select = _visible.Any(row => !row.Selected);
        foreach (var row in _visible) row.Selected = select;
        RuleList.Items.Refresh();
        RefreshControls();
    }

    private void EditList_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedServer is not { } server || _model == null || Dialogs == null) return;
        string text = _model.GetRoutingRuleList(_kind, server);
        string error = "";
        do
        {
            var entered = Dialogs.ShowMultiLineInputDialog($"{error}\n{AddHelp.Text}", $"Редактировать · {CategoryName()}", text, "Проверить замену");
            if (entered == null) return;
            text = entered;
            if (_model.ReplaceRoutingRules(_kind, server, text, Confirm, out error))
            {
                EditorStatus.Text = error;
                RefreshRules();
                return;
            }
        } while (error.Length != 0);

        bool Confirm(string action, IReadOnlyList<string> changes) => new IssuesDialog("Подтвердите изменение списка",
            $"Правки для «{server.DisplayName}» будут сохранены в черновике.", changes, action)
            { Owner = Window.GetWindow(this) }.ShowDialog() == true;
    }

    private void Delete_Click(object sender, RoutedEventArgs e) => DeleteRules(all: false);
    private void DeleteAll_Click(object sender, RoutedEventArgs e) => DeleteRules(all: true);

    private void DeleteRules(bool all)
    {
        if (SelectedServer is not { } server) return;
        var items = all ? _all : _visible.Where(row => row.Selected).Select(row => row.Item).ToArray();
        bool Confirm(int count) => MessageBox.Show(Window.GetWindow(this),
            $"Удалить правил: {count}. Сервер «{server.DisplayName}», категория «{CategoryName()}».",
            "Удалить правила", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
        int removed = _model!.DeleteServerRoutingRules(_kind, server, items, Confirm);
        if (removed == 0) return;
        EditorStatus.Text = $"Удалено правил: {removed}. Изменения в черновике.";
        RefreshRules();
    }

    private string CategoryName() => _kind switch
    {
        RedirectKind.Process => "Приложения", RedirectKind.Domain => "Домены", _ => "IP"
    };

    private void Add_Click(object sender, RoutedEventArgs e) => AddRules([], AddRuleBox.Text);

    private void BrowseExe_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Выбрать приложения Windows", Filter = "Программы Windows (*.exe)|*.exe", Multiselect = true };
        if (dialog.ShowDialog(Window.GetWindow(this)) == true)
            AddRules(dialog.FileNames.Select(Path.GetFileName).OfType<string>(), string.Empty);
    }

    private void AddRules(IEnumerable<string> selected, string typed)
    {
        if (SelectedServer is not { } server) return;
        var invalid = typed.Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(value => RoutingRuleInput.Normalize(_kind, value) == null).ToArray();
        if (invalid.Length != 0)
        {
            EditorStatus.Text = $"Неверный ввод: {string.Join(", ", invalid.Take(3))}. {AddHelp.Text}";
            return;
        }
        if (_model!.AssignRoutingRules(_kind, server, selected, typed, ConfirmTransfer, out string report))
        {
            AddRuleBox.Clear();
            RefreshRules();
        }
        EditorStatus.Text = report;
    }

    private bool ConfirmTransfer(string target, IReadOnlyList<string> rules) => new IssuesDialog("Подтвердите перенос правил",
        $"Перенести указанные правила на «{target}»?", rules, "Подтвердить перенос") { Owner = Window.GetWindow(this) }.ShowDialog() == true;

    private void Pick_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedServer is not { } server) return;
        var picker = new RoutingAssignmentsWindow(_model!, _kind, initialServer: server) { Owner = Window.GetWindow(this) };
        if (picker.ShowDialog() != true) return;
        EditorStatus.Text = picker.Report;
        RefreshRules();
    }

    private sealed class RuleRow(RedirectItemViewModel item)
    {
        public RedirectItemViewModel Item { get; } = item;
        public bool Selected { get; set; }
    }
}
