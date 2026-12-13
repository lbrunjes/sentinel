namespace Sentinel.Core;

public static class ProcessTree
{
    public sealed record Row(ProcInfo Proc, int Depth, string Prefix);

    /// <summary>
    /// A parent link is trusted only if the parent started before the child. On Windows a PID can be
    /// reused after the real parent exits, which would otherwise create bogus (even cyclic) trees.
    /// </summary>
    public static bool IsPlausibleParent(ProcInfo child, ProcInfo parent)
    {
        if (child.Pid == parent.Pid) return false;
        if (child.StartTime is { } c && parent.StartTime is { } p && p > c.AddSeconds(1)) return false;
        return true;
    }

    /// <summary>Flatten the process forest depth-first. With a filter, matching processes are shown with their ancestors.</summary>
    public static List<Row> Build(IReadOnlyList<ProcInfo> procs, Func<ProcInfo, bool>? filter = null)
    {
        var byPid = new Dictionary<int, ProcInfo>();
        foreach (var p in procs) byPid[p.Pid] = p;

        var children = new Dictionary<int, List<ProcInfo>>();
        var roots = new List<ProcInfo>();
        foreach (var p in procs)
        {
            if (byPid.TryGetValue(p.ParentPid, out var parent) && IsPlausibleParent(p, parent))
            {
                if (!children.TryGetValue(parent.Pid, out var list)) children[parent.Pid] = list = new();
                list.Add(p);
            }
            else roots.Add(p);
        }

        HashSet<int>? visible = null;
        if (filter != null)
        {
            visible = new HashSet<int>();
            foreach (var p in procs)
            {
                if (!filter(p)) continue;
                // Mark the match and its ancestors.
                var cur = p;
                for (int guard = 0; cur != null && guard < 512 && visible.Add(cur.Pid); guard++)
                    cur = byPid.TryGetValue(cur.ParentPid, out var par) && IsPlausibleParent(cur, par) ? par : null;
            }
        }

        var rows = new List<Row>();
        var emitted = new HashSet<int>();
        foreach (var r in roots.OrderBy(r => r.Pid))
            Walk(r, 0, "", "", rows, children, visible, emitted);
        return rows;
    }

    static void Walk(ProcInfo p, int depth, string prefix, string childIndent, List<Row> rows,
        Dictionary<int, List<ProcInfo>> children, HashSet<int>? visible, HashSet<int> emitted)
    {
        if (visible != null && !visible.Contains(p.Pid)) return;
        if (!emitted.Add(p.Pid)) return; // cycle protection
        rows.Add(new Row(p, depth, prefix));
        if (!children.TryGetValue(p.Pid, out var kids)) return;
        var shown = kids.Where(k => visible == null || visible.Contains(k.Pid)).OrderBy(k => k.Pid).ToList();
        for (int i = 0; i < shown.Count; i++)
        {
            bool last = i == shown.Count - 1;
            Walk(shown[i], depth + 1, childIndent + (last ? "└─ " : "├─ "), childIndent + (last ? "   " : "│  "),
                rows, children, visible, emitted);
        }
    }

    /// <summary>
    /// The calling-process chain from the oldest known ancestor down to <paramref name="pid"/>.
    /// <paramref name="lookup"/> may consult both the live snapshot and the recorder's history, so the
    /// chain of a short-lived process can be reconstructed after the fact.
    /// </summary>
    public static List<ProcInfo> Chain(int pid, Func<int, ProcInfo?> lookup)
    {
        var chain = new List<ProcInfo>();
        var seen = new HashSet<int>();
        var cur = lookup(pid);
        while (cur != null && seen.Add(cur.Pid) && chain.Count < 256)
        {
            chain.Add(cur);
            if (cur.ParentPid == cur.Pid || (cur.ParentPid == 0 && cur.Pid != 0)) break;
            var parent = lookup(cur.ParentPid);
            if (parent == null || !IsPlausibleParent(cur, parent)) break;
            cur = parent;
        }
        chain.Reverse();
        return chain;
    }

    public static List<ProcInfo> Children(int pid, IEnumerable<ProcInfo> procs, ProcInfo? self) =>
        procs.Where(p => p.ParentPid == pid && p.Pid != pid && (self == null || IsPlausibleParent(p, self)))
             .OrderBy(p => p.Pid).ToList();
}
