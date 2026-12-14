using System.Security.Cryptography;
using System.Text;

namespace Sentinel.Core;

/// <summary>
/// Per-process GUIDs in the spirit of Sysmon's ProcessGuid: a PID is only unique while the process
/// lives, but (machine, PID, start time) is unique forever, so events about the same process can be
/// joined even after its PID is reused. Start times are rounded to 10 ms because Linux reports them
/// in clock ticks.
/// </summary>
public static class ProcessGuids
{
    static readonly Lazy<string> Machine = new(ReadMachineId);

    public static string MachineId => Machine.Value;

    public static string For(int pid, DateTime? start)
    {
        long ticks = start.HasValue ? start.Value.ToUniversalTime().Ticks / TimeSpan.TicksPerMillisecond / 10 : 0;
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{Machine.Value}|{pid}|{ticks}"));
        return new Guid(hash.AsSpan(0, 16)).ToString("B");
    }

    static string ReadMachineId()
    {
        try
        {
            if (OperatingSystem.IsLinux())
                foreach (var f in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
                    if (File.Exists(f)) return File.ReadAllText(f).Trim();
            if (OperatingSystem.IsWindows())
                using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                    if (key?.GetValue("MachineGuid") is string g) return g;
        }
        catch { }
        return Environment.MachineName;
    }
}
