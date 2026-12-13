using Sentinel.Platform;
using Sentinel.Signing;

namespace Sentinel.Core;

/// <summary>Builds the list of files to examine for certificate extraction.</summary>
public static class Targets
{
    public static List<FileTarget> ForProcesses(IPlatform platform, IEnumerable<ProcInfo> procs, bool includeModules)
    {
        var list = new List<FileTarget>();
        foreach (var p in procs)
        {
            var read = platform.GetExecutableReadPath(p);
            if (read != null) list.Add(new FileTarget(p.ExePath ?? read, read));
            if (!includeModules) continue;
            foreach (var m in platform.GetModules(p.Pid))
                list.Add(FileTarget.Of(m));
        }
        return list;
    }

    public static IEnumerable<FileTarget> ForPaths(IEnumerable<string> paths)
    {
        foreach (var path in paths)
        {
            if (File.Exists(path)) { yield return FileTarget.Of(Path.GetFullPath(path)); continue; }
            if (!Directory.Exists(path)) continue;
            var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var f in Directory.EnumerateFiles(path, "*", opts))
                if (LooksSignable(f)) yield return FileTarget.Of(f);
        }
    }

    static readonly HashSet<string> SignableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".efi", ".ocx", ".cpl", ".scr", ".drv", ".mui", ".winmd", ".cat", ".p7b", ".p7s",
        ".ko", ".signed",
    };

    /// <summary>Cheap pre-filter for directory scans: known extensions, or a PE/ELF header.</summary>
    static bool LooksSignable(string path)
    {
        var name = Path.GetFileName(path);
        if (SignableExtensions.Contains(Path.GetExtension(path)) || name.EndsWith(".ko.gz", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith(".ko.zst", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".ko.xz", StringComparison.OrdinalIgnoreCase))
            return true;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            Span<byte> b = stackalloc byte[4];
            int n = fs.ReadAtLeast(b, 4, throwOnEndOfStream: false);
            return (n >= 2 && b[0] == 'M' && b[1] == 'Z') || (n == 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F');
        }
        catch { return false; }
    }
}
