using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

internal static class AdvancedScrollTests
{
    internal static async Task RunAsync(string directory)
    {
        var config = new ClientConfigService(Path.Combine(directory, "advanced-scroll.json"));
        await config.SaveAsync(new ClientConfig
        {
            Servers =
            [
                new ServerEntry
                {
                    ProfileId = new string('a', 32), ServerIp = "8.8.8.8", ConnectionName = "Стокгольм",
                    RedirectProcesses = Enumerable.Range(1, 40).Select(i => $"app-{i}.exe").ToList(),
                    RedirectIps = Enumerable.Range(1, 40).Select(i => $"198.51.100.{i}").ToList(),
                    RedirectDomains = Enumerable.Range(1, 40).Select(i => $"app{i}.example.org").ToList()
                }
            ]
        });
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(new InactiveService(), config, dialogs);
        await model.Initialization;

        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA Client;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        IntPtr originalContext = SetThreadDpiAwarenessContext(new IntPtr(-4));
        try
        {
            await CheckWindowAsync(model, dialogs, 1000, 570, 96, 3, "advanced-scroll-100.png");
            await CheckWindowAsync(model, dialogs, 1000, 570, 144, 3, "advanced-scroll-150-standard.png");
            await CheckWindowAsync(model, dialogs, 855, 530, 144, 1, "advanced-scroll-150.png");
        }
        finally
        {
            if (originalContext != IntPtr.Zero) SetThreadDpiAwarenessContext(originalContext);
            resources.Remove(pages);
            resources.Remove(fluent);
        }
    }

    private static async Task CheckWindowAsync(MainViewModel model, IDialogService dialogs,
        int width, int height, int dpi, int expectedColumns, string fileName)
    {
        var center = new NotificationCenter();
        var notification = center.Show("Проверка прокрутки", new string('А', 150), NotificationKind.Warning);
        var window = new MainWindow(model, center, dialogs) { Width = width, Height = height };
        try
        {
            window.Show();
            window.Activate();
            SetWindowDpi(window, width, height, dpi);
            await LayoutAsync(window);

            var routeNav = (RadioButton)window.FindName("NavRoutes");
            routeNav.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Find<Button>(window, button => Equals(button.Tag, "Advanced") && button.IsVisible)
                .RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);

            var viewer = Find<ScrollViewer>(window, candidate => candidate.Name == "AdvancedTabScroller");
            var viewport = Find<ScrollContentPresenter>(viewer, candidate => candidate.Name == "PART_ScrollContentPresenter");
            var groups = Find<UniformGrid>(viewer, grid => grid.Children.Count == 3);
            Assert(groups.Columns == expectedColumns && viewer.ScrollableHeight > 0, "rules must fit inside a reachable viewport");
            var targets = Descendants(viewer).OfType<Button>()
                .Where(button => button.Content is string caption && (caption.StartsWith("Назначить", StringComparison.Ordinal) ||
                    caption is "Редактировать…" or "Удалить")).ToHashSet();
            Assert(targets.Count == 9, "all rule buttons must be present");

            var dismiss = Find<Button>(window, button => button.Name == "DismissButton" && button.IsVisible);
            Assert(dismiss.IsEnabled && center.Items.Contains(notification), "notification must occupy the settings viewport");
            dismiss.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Assert(center.Items.Count == 0 && viewer.ViewportHeight > 0, "closing the notification must leave the viewport accessible");

            var firstList = Find<ListBox>(viewer, list => list.Name == "RedirectProcessesListBox");
            var listViewer = Find<ScrollViewer>(firstList, _ => true);
            listViewer.ScrollToTop();
            viewer.ScrollToTop();
            await LayoutAsync(window);
            Assert(listViewer.ScrollableHeight > 0, "long rules list must have its own bounded viewport");
            Wheel(listViewer, -120);
            await LayoutAsync(window);
            Assert(listViewer.VerticalOffset > 0 && viewer.VerticalOffset == 0, "wheel must first scroll the rules list");

            listViewer.ScrollToBottom();
            await LayoutAsync(window);
            Wheel(listViewer, -120);
            await LayoutAsync(window);
            Assert(viewer.VerticalOffset > 0, "wheel must continue in the surrounding page at the end of a list");

            viewer.ScrollToTop();
            await LayoutAsync(window);
            var mouseTargets = targets.ToHashSet();
            while (true)
            {
                mouseTargets.RemoveWhere(button => IsMouseTarget(window, viewport, button));
                if (mouseTargets.Count == 0 || viewer.VerticalOffset >= viewer.ScrollableHeight) break;
                double offset = viewer.VerticalOffset;
                Wheel(viewport, -120);
                await LayoutAsync(window);
                Assert(viewer.VerticalOffset > offset, "wheel must advance through the rules page");
            }
            Assert(mouseTargets.Count == 0, $"wheel and pointer missed {mouseTargets.Count} rule buttons");
            viewer.ScrollToTop();
            await LayoutAsync(window);

            var name = Find<TextBox>(viewer, element => element.Name == "ConnectionNameBox");
            Assert(Keyboard.Focus(name) == name, "keyboard focus must enter server settings");
            var reached = new HashSet<Button>();
            for (int i = 0; i < 90 && reached.Count < targets.Count; i++)
            {
                var focused = Keyboard.FocusedElement as UIElement;
                if (focused == null || !focused.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next))) break;
                await LayoutAsync(window);
                if (Keyboard.FocusedElement is not Button button || !targets.Contains(button)) continue;
                var centerOfButton = new Point(button.ActualWidth / 2, button.ActualHeight / 2);
                var inViewport = button.TranslatePoint(centerOfButton, viewport);
                Assert(inViewport.X >= 0 && inViewport.X < viewport.ActualWidth &&
                    inViewport.Y >= 0 && inViewport.Y < viewport.ActualHeight, $"Tab did not reveal {button.Content}");
                var atWindow = button.TranslatePoint(centerOfButton, window);
                var hit = window.InputHitTest(atWindow) as DependencyObject;
                Assert(HasAncestor(hit, button), $"mouse cannot hit {button.Content} after scrolling");
                reached.Add(button);
            }
            Assert(reached.Count == targets.Count, $"Tab reached only {reached.Count} of {targets.Count} rule buttons");

            string? snapshots = Environment.GetEnvironmentVariable("MIGA_SCROLL_SNAPSHOT_DIRECTORY");
            var frame = (FrameworkElement)window.FindName("ShellFrame");
            var scale = VisualTreeHelper.GetDpi(frame);
            Assert(Math.Abs(scale.DpiScaleX - dpi / 96.0) < .01, $"WPF did not apply requested DPI {dpi}");
            if (!string.IsNullOrEmpty(snapshots))
            {
                var bitmap = new RenderTargetBitmap((int)Math.Ceiling(frame.ActualWidth * scale.DpiScaleX),
                    (int)Math.Ceiling(frame.ActualHeight * scale.DpiScaleY),
                    scale.PixelsPerInchX, scale.PixelsPerInchY, PixelFormats.Pbgra32);
                bitmap.Render(frame);
                var encoder = new PngBitmapEncoder();
                encoder.Frames.Add(BitmapFrame.Create(bitmap));
                using var stream = File.Create(Path.Combine(snapshots, fileName));
                encoder.Save(stream);
            }
            Console.WriteLine($"Advanced rules: {width}x{height} DIP, {dpi} DPI, {expectedColumns} column(s), " +
                $"{reached.Count}/9 keyboard and mouse targets, wheel and notification dismissal passed");
        }
        finally
        {
            center.Dismiss(notification);
            window.Close();
        }
    }

    private static bool IsMouseTarget(Window window, ScrollContentPresenter viewport, Button button)
    {
        var center = new Point(button.ActualWidth / 2, button.ActualHeight / 2);
        var position = button.TranslatePoint(center, viewport);
        if (position.X < 0 || position.X >= viewport.ActualWidth || position.Y < 0 || position.Y >= viewport.ActualHeight)
            return false;
        return HasAncestor(window.InputHitTest(button.TranslatePoint(center, window)) as DependencyObject, button);
    }

    private static void Wheel(UIElement source, int delta)
    {
        var preview = new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, delta)
        {
            RoutedEvent = UIElement.PreviewMouseWheelEvent
        };
        source.RaiseEvent(preview);
        if (!preview.Handled)
            source.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, delta)
            {
                RoutedEvent = UIElement.MouseWheelEvent
            });
    }

    private static Task LayoutAsync(Window window) =>
        window.Dispatcher.InvokeAsync(window.UpdateLayout, DispatcherPriority.ApplicationIdle).Task;

    private static bool HasAncestor(DependencyObject? node, DependencyObject ancestor)
    {
        for (; node != null; node = node is Visual ? VisualTreeHelper.GetParent(node) : LogicalTreeHelper.GetParent(node))
            if (node == ancestor) return true;
        return false;
    }

    private static T Find<T>(DependencyObject root, Func<T, bool> predicate) where T : DependencyObject =>
        Descendants(root).OfType<T>().First(predicate);

    private static IEnumerable<DependencyObject> Descendants(DependencyObject owner)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(owner); i++)
        {
            var node = VisualTreeHelper.GetChild(owner, i);
            yield return node;
            foreach (var child in Descendants(node)) yield return child;
        }
    }

    private static void SetWindowDpi(Window window, int width, int height, int dpi)
    {
        if (Math.Abs(VisualTreeHelper.GetDpi(window).DpiScaleX - dpi / 96.0) < .01) return;
        IntPtr handle = new WindowInteropHelper(window).Handle;
        if (!GetWindowRect(handle, out var bounds)) throw new InvalidOperationException("Could not read window bounds");
        bounds.Right = bounds.Left + width * dpi / 96;
        bounds.Bottom = bounds.Top + height * dpi / 96;
        // Exercise WPF's per-window DPI transition without changing Windows display settings.
        SendMessage(handle, 0x02E0, new IntPtr(dpi | dpi << 16), ref bounds);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")]
    private static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hwnd, out Rect rect);
    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessage(IntPtr hwnd, uint message, IntPtr wParam, ref Rect rect);

    private sealed class InactiveService : ILocalServiceManager
    {
        public ServiceControllerStatus? GetStatus() => ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException();
        public void Stop() => throw new InvalidOperationException();
        public void ReloadConfig() => throw new InvalidOperationException();
    }
}
