using System;
using System.Collections.Generic;
using System.ServiceProcess;
using System.Text;

namespace MIGA_Agent.Services
{
    public interface ILocalServiceManager
    {
        ServiceControllerStatus? GetStatus();
        void Start();
        void Stop();
        void ReloadConfig();
        Task<bool> HasAppliedConfigurationAsync(string configPath, string revision) => Task.FromResult(false);
        Task<string?> ReadAppliedRoutingModeAsync(string configPath) => Task.FromResult<string?>(null);
        Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token);
    }
}
