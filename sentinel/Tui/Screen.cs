using System.Text;

namespace Sentinel.Tui;

/// <summary>
/// A tiny full-screen terminal renderer: ANSI/VT escape sequences, alternate screen buffer, one
/// write per frame. Works in Windows Terminal / conhost (VT mode enabled) and any Linux terminal.
/// </summary>
public sealed class Screen : IDisposable
{
    public const string Reset = "\x1b[0m";
    public const string Bold = "\x1b[1m";
    public const string Dim = "\x1b[2m";
    public const string Reverse = "\x1b[7m";
    public const string Title = "\x1b[1;30;46m";     // black on cyan
    public const string Header = "\x1b[1;4m";
    public const string Cyan = "\x1b[36m";
    public const string Green = "\x1b[32m";
    public const string Yellow = "\x1b[33m";
    public const string Red = "\x1b[31m";
    public const string Magenta = "\x1b[35m";
    public const string Selected = "\x1b[30;47m";

    readonly StringBuilder _sb = new(64 * 1024);
    int _row;
    bool _clear;

    public int Width { get; private set; }
    public int Height { get; private set; }

    public Screen()
    {
        if (OperatingSystem.IsWindows()) Platform.Windows.Native.EnableVirtualTerminal();
        Console.OutputEncoding = Encoding.UTF8;
        Console.TreatControlCAsInput = true;
        Console.Out.Write("\x1b[?1049h\x1b[?25l\x1b[2J");
        Console.Out.Flush();
        UpdateSize();
    }

    /// <summary>Returns true when the terminal size changed.</summary>
    public bool UpdateSize()
    {
        int w, h;
        try { w = Console.WindowWidth; h = Console.WindowHeight; }
        catch { w = 120; h = 40; }
        w = Math.Max(w, 40);
        h = Math.Max(h, 10);
        if (w == Width && h == Height) return false;
        Width = w;
        Height = h;
        _clear = true;
        return true;
    }

    public void Begin()
    {
        _sb.Clear();
        if (_clear) { _sb.Append("\x1b[2J"); _clear = false; }
        _row = 0;
    }

    public int Row => _row;
    public int Remaining => Height - _row;

    /// <summary>Write one full-width line. Text is sanitised, truncated with an ellipsis and padded.</summary>
    public void Line(string text, string style = "")
    {
        if (_row >= Height) return;
        _sb.Append("\x1b[").Append(_row + 1).Append(";1H");
        if (style.Length > 0) _sb.Append(style);
        _sb.Append(Fit(text, Width - 1));
        _sb.Append(Reset);
        _row++;
    }

    /// <summary>A line made of differently styled segments (each segment is trimmed to what still fits).</summary>
    public void Segments(params (string Text, string Style)[] parts)
    {
        if (_row >= Height) return;
        _sb.Append("\x1b[").Append(_row + 1).Append(";1H");
        int left = Width - 1;
        string last = "";
        foreach (var (text, style) in parts)
        {
            last = style;
            if (left <= 0) break;
            var t = Clean(text);
            if (t.Length > left) t = left > 1 ? t[..(left - 1)] + "…" : t[..left];
            if (style.Length > 0) _sb.Append(style);
            _sb.Append(t).Append(Reset);
            left -= t.Length;
        }
        if (left > 0) _sb.Append(last).Append(' ', left).Append(Reset);
        _row++;
    }

    public void FillTo(int row)
    {
        while (_row < Math.Min(row, Height)) Line("");
    }

    public void End()
    {
        FillTo(Height);
        Console.Out.Write(_sb.ToString());
        Console.Out.Flush();
    }

    public static string Fit(string text, int width)
    {
        if (width <= 0) return "";
        var t = Clean(text);
        if (t.Length > width) return width > 1 ? t[..(width - 1)] + "…" : t[..width];
        return t.PadRight(width);
    }

    static string Clean(string s)
    {
        if (s.AsSpan().IndexOfAnyInRange('\0', '\x1f') < 0 && !s.Contains('\x7f')) return s;
        var sb = new StringBuilder(s.Length);
        foreach (var c in s) sb.Append(c < ' ' || c == '\x7f' ? ' ' : c);
        return sb.ToString();
    }

    public void Dispose()
    {
        Console.Out.Write("\x1b[0m\x1b[2J\x1b[?25h\x1b[?1049l");
        Console.Out.Flush();
        try { Console.TreatControlCAsInput = false; } catch { }
    }
}
