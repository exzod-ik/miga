using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using Intersection = MIGA_Agent.Services.RulePlan.Intersection;

namespace MIGA_Agent.Views.Dialogs;

public partial class RuleListPreviewDialog : Window
{
    private sealed record Category(RedirectKind Kind, string Title, string[] Values);

    private sealed record Row(string Value, bool Children, Intersection[] Issues)
    {
        public string Display => Children ? Value + " · с дочерними процессами" : Value;
        public Visibility DetailVisibility => Issues.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        public bool HasError => Issues.Any(i => i.Winner == null);
        public string Message => Issues.Length == 0 ? "" : HasError ? "⊗ Разрешить конфликт" :
            Issues.All(i => i.Value != Value) ? "⚠ Пересечение правил" :
            Issues.All(i => i.Winner?.Server == Issues[0].Winner?.Server)
                ? $"⚠ Приоритет · {Issues[0].Winner!.Label}" : "⚠ Разные серверы";
    }

    private readonly string _listId;
    private readonly RuleList _list;
    private readonly Func<Window, Intersection[], RulePlan?> _resolve;
    private Category? _category;
    private RulePlan _plan;
    private Row[] _rows = [];

    internal RuleListPreviewDialog(RuleList list, RulePlan plan, Func<Window, Intersection[], RulePlan?> resolve)
    {
        InitializeComponent();
        Title = list.Name;
        SourceInfo.Text = $"Просмотр · Из каталога · Только чтение · v{list.Version}";
        _listId = list.Id;
        _list = list;
        _plan = plan;
        _resolve = resolve;
        var categories = new[]
        {
            new Category(RedirectKind.Process, "Приложения", list.Apps),
            new Category(RedirectKind.Domain, "Домены", list.Domains),
            new Category(RedirectKind.Ip, "IP", list.Ips)
        }.Where(c => c.Values.Length > 0).ToArray();
        int longest = Math.Max(list.Apps.Length, Math.Max(list.Domains.Length, list.Ips.Length));
        Height = Math.Min(SystemParameters.WorkArea.Height, 270 + 32 * Math.Min(12, longest));
        if (categories.Length <= 1)
        {
            var only = categories.FirstOrDefault();
            Categories.Children.Add(new TextBlock { FontSize = 19, FontWeight = FontWeights.SemiBold,
                Text = only == null ? "Правила" : $"{only.Title} ({only.Values.Length})" });
        }
        else foreach (var category in categories)
        {
            var tab = new RadioButton { Content = $"{category.Title} ({category.Values.Length})",
                Style = (Style)FindResource("MigaPageChoice"), IsChecked = category == categories[0] };
            tab.Checked += (_, _) => { Search.Clear(); ShowCategory(category); };
            Categories.Children.Add(tab);
        }
        Search.IsEnabled = list.Count > 0;
        ShowCategory(categories.FirstOrDefault());
    }

    internal void RefreshPlan(RulePlan plan)
    {
        _plan = plan;
        ShowCategory(_category);
    }

    private void ShowCategory(Category? category)
    {
        _category = category;
        Summary.Visibility = Visibility.Collapsed;
        if (category != null)
        {
            var issues = _plan.Intersections.Where(i => i.Kind == category.Kind && i.Affects(_listId)).ToArray();
            var byValue = issues.SelectMany(i => i.Participants.Where(p => p.Id == _listId)
                .Select(p => (p.Value, Issue: i))).ToLookup(p => p.Value, p => p.Issue);
            bool common = issues.Length > 0 && category.Values.All(value => byValue[value].Any(i => i.Value == value)) &&
                issues.All(i => i.Winner?.Id == issues[0].Winner?.Id);
            if (common)
            {
                var winner = issues[0].Winner;
                CommonMessage.Text = winner == null ? "⊗ Разрешить конфликты для всех правил" :
                    $"⚠ Приоритет у списка «{winner.Name}» · сервер «{winner.Label}»";
                CommonLink.SetResourceReference(Hyperlink.ForegroundProperty,
                    winner == null ? "MigaRuleConflictBrush" : "SystemFillColorCautionBrush");
                CommonLink.Tag = issues;
                Summary.Background = (System.Windows.Media.Brush)new System.Windows.Media.BrushConverter()
                    .ConvertFromString(winner == null ? "#26EB4242" : "#27EEAA19")!;
                Summary.Visibility = Visibility.Visible;
            }
            _rows = category.Values.Select(value => new Row(value, category.Kind == RedirectKind.Process && _list.IncludesChildren(value), common ? [] : byValue[value].DistinctBy(i => i.Key).ToArray())).ToArray();
        }
        Filter();
        if (Rows.Items.Count > 0) Rows.ScrollIntoView(Rows.Items[0]);
    }

    private void Details_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Hyperlink { Tag: Intersection[] entries }) return;
        var related = _plan.Intersections.Where(i => i.Participants.Any(p => p.Id == _listId));
        if (_resolve(this, entries.Concat(related).DistinctBy(i => i.Key).ToArray()) is not { } updated) return;
        _plan = updated;
        ShowCategory(_category);
    }

    private void Search_Changed(object sender, TextChangedEventArgs e) => Filter();

    private void Filter()
    {
        var query = Search.Text.Trim();
        Placeholder.Visibility = Search.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        Rows.ItemsSource = query.Length == 0 ? _rows : _rows.Where(r => r.Value.Contains(query, StringComparison.OrdinalIgnoreCase)).ToArray();
        Count.Text = query.Length == 0 ? "" : $"Найдено: {Rows.Items.Count} из {_rows.Length}";
        Empty.Text = _category == null ? "В списке нет правил" : "Правила не найдены";
        Empty.Visibility = Rows.Items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
