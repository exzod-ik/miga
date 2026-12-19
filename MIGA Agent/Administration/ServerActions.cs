namespace MIGA_Agent.ViewModels;

internal enum ServerState
{
    Unknown,
    Disconnected,
    NotInstalled,
    InsufficientRights,
    KeyChanged,
    InstallationCheckFailed,
    DifferentBuild,
    BuildCheckFailed,
    ServiceCheckFailed,
    Stopped,
    Running
}

internal enum ServiceAction { None, Install, ConfirmBinding, Update, Start, Stop, Retry }

internal static class ServerActions
{
    internal static ServiceAction For(ServerState state) => state switch
    {
        ServerState.NotInstalled => ServiceAction.Install,
        ServerState.KeyChanged => ServiceAction.ConfirmBinding,
        ServerState.DifferentBuild => ServiceAction.Update,
        ServerState.Stopped => ServiceAction.Start,
        ServerState.Running => ServiceAction.Stop,
        ServerState.InstallationCheckFailed or ServerState.ServiceCheckFailed or ServerState.BuildCheckFailed
            or ServerState.Unknown => ServiceAction.Retry,
        _ => ServiceAction.None
    };

    internal static string Caption(ServiceAction action) => action switch
    {
        ServiceAction.Install => "Установить службу",
        ServiceAction.ConfirmBinding => "Подтвердить привязку",
        ServiceAction.Update => "Обновить службу",
        ServiceAction.Start => "Запустить",
        ServiceAction.Stop => "Остановить",
        ServiceAction.Retry => "Повторить проверку",
        _ => ""
    };
}
