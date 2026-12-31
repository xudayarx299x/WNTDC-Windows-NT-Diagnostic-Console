using System.Windows;
using System.Windows.Threading;

namespace WntdcNative;

public partial class App : Application
{
    public App()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            var ex = args.ExceptionObject as Exception;
            MessageBox.Show(
                ex?.ToString() ?? "Unknown fatal error.",
                "Windows NT Diagnostic Console — Startup Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        };
    }

    private void App_DispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(
            e.Exception.Message,
            "Windows NT Diagnostic Console — Error",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
        e.Handled = true;
    }
}
