using System;
using System.Collections.Generic;
using System.ServiceProcess;
using System.Text;

namespace MIGA_Agent.Services
{
    public enum CaptureState { Healthy, Missing, Conflict, Incompatible, SetupFailed, ReaderStopped, Lost, WaitingNetwork }

    public interface ILocalServiceManager
    {
        ServiceControllerStatus? GetStatus();
        CaptureState Capture => CaptureState.Healthy;
        void Start();
        void Stop();
        void ReloadConfig();
        Task<bool> HasAppliedConfigurationAsync(string configPath, string revision) => Task.FromResult(false);
        Task<string?> ReadAppliedRoutingModeAsync(string configPath) => Task.FromResult<string?>(null);
        Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token);
    }
}
