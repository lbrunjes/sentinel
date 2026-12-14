using Sentinel.Core;

namespace Sentinel.Platform;

/// <summary>Operating-system specific data collection.</summary>
public interface IPlatform
{
    string Name { get; }
    bool IsElevated { get; }

    /// <summary>Full snapshot: processes, owners, sockets (attached to owners) and open-file counts.</summary>
    SystemSnapshot Snapshot();

    /// <summary>Cheap enumeration of live PIDs for the polling recorder. Values may carry partial info or be null.</summary>
    Dictionary<int, ProcInfo?> QuickList();

    /// <summary>Read one process as fast as possible; null if it is gone.</summary>
    ProcInfo? Query(int pid);

    OpenFilesResult GetOpenFiles(int pid);

    /// <summary>Current TCP/UDP sockets with owning PIDs (cheaper than a full snapshot).</summary>
    List<SocketEntry> GetSocketsWithOwners();

    /// <summary>Loaded images with base address and size (for listdlls-style output).</summary>
    List<ModuleInfo> GetModuleDetails(int pid);

    /// <summary>Executable images mapped into the process (DLLs / shared objects), excluding the main exe.</summary>
    List<string> GetModules(int pid);

    /// <summary>A path that can be opened to read the process's main executable (may differ from the display path).</summary>
    string? GetExecutableReadPath(ProcInfo p);

    IProcessWatcher CreateWatcher(bool forcePolling);
}

/// <summary>Source of process start/exit events.</summary>
public interface IProcessWatcher : IDisposable
{
    string Mode { get; }
    event Action<ProcEvent>? EventOccurred;
    /// <summary>Throws if the mechanism is unavailable (e.g. not elevated).</summary>
    void Start();
}

public sealed record ModuleInfo(string Path, ulong Base, ulong Size);

public static class PlatformFactory
{
    public static IPlatform Create()
    {
        if (OperatingSystem.IsWindows()) return new WindowsPlatform();
        if (OperatingSystem.IsLinux()) return new LinuxPlatform();
        throw new PlatformNotSupportedException("sentinel supports Windows and Linux only.");
    }
}
