using System.Collections.Concurrent;
using System.IO;
using System.Management;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: SupportedOSPlatform("windows")]
[assembly: InternalsVisibleTo("WNTDC.Tests")]

namespace WntdcNative;

public enum DiagnosticStatus
{
    Success,
    Empty,
    PermissionDenied,
    ApiFailure,
    Timeout,
    Unsupported,
    Cancelled
}

public enum MetricOrigin
{
    Measured,
    Estimated,
    Unavailable
}

public enum LogSeverity
{
    Info,
    Warning,
    Error,
    Audit
}

/// <summary>
/// Centralized diagnostic result wrapper distinguishing success, empty results,
/// permission denial, API failures, timeouts, and unsupported hardware/features.
/// </summary>
public sealed class DiagnosticResult<T>
{
    public bool Success { get; init; }
    public DiagnosticStatus Status { get; init; }
    public T? Data { get; init; }
    public string ErrorCode { get; init; } = "";
    public string ErrorMessage { get; init; } = "";
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.Now;
    public TimeSpan Duration { get; init; } = TimeSpan.Zero;
    public string Source { get; init; } = "";

    public static DiagnosticResult<T> Ok(T data, string source = "", TimeSpan? duration = null) => new()
    {
        Success = true,
        Status = DiagnosticStatus.Success,
        Data = data,
        Source = source,
        Duration = duration ?? TimeSpan.Zero
    };

    public static DiagnosticResult<T> Empty(string source = "", string message = "No data returned.", TimeSpan? duration = null) => new()
    {
        Success = true,
        Status = DiagnosticStatus.Empty,
        Data = default,
        ErrorCode = "EMPTY",
        ErrorMessage = message,
        Source = source,
        Duration = duration ?? TimeSpan.Zero
    };

    public static DiagnosticResult<T> Denied(string source, string message, string errorCode = "E_ACCESSDENIED", TimeSpan? duration = null)
    {
        DiagnosticLogger.Log(LogSeverity.Warning, source, $"{errorCode}: {message}");
        return new DiagnosticResult<T>
        {
            Success = false,
            Status = DiagnosticStatus.PermissionDenied,
            ErrorCode = errorCode,
            ErrorMessage = message,
            Source = source,
            Duration = duration ?? TimeSpan.Zero
        };
    }

    public static DiagnosticResult<T> Fail(string source, string message, string errorCode = "E_API", TimeSpan? duration = null)
    {
        DiagnosticLogger.Log(LogSeverity.Error, source, $"{errorCode}: {message}");
        return new DiagnosticResult<T>
        {
            Success = false,
            Status = DiagnosticStatus.ApiFailure,
            ErrorCode = errorCode,
            ErrorMessage = message,
            Source = source,
            Duration = duration ?? TimeSpan.Zero
        };
    }

    public static DiagnosticResult<T> TimedOut(string source, string message, TimeSpan? duration = null)
    {
        DiagnosticLogger.Log(LogSeverity.Warning, source, $"TIMEOUT: {message}");
        return new DiagnosticResult<T>
        {
            Success = false,
            Status = DiagnosticStatus.Timeout,
            ErrorCode = "E_TIMEOUT",
            ErrorMessage = message,
            Source = source,
            Duration = duration ?? TimeSpan.Zero
        };
    }

    public static DiagnosticResult<T> Unsupported(string source, string message, TimeSpan? duration = null)
    {
        DiagnosticLogger.Log(LogSeverity.Info, source, $"UNSUPPORTED: {message}");
        return new DiagnosticResult<T>
        {
            Success = false,
            Status = DiagnosticStatus.Unsupported,
            ErrorCode = "E_UNSUPPORTED",
            ErrorMessage = message,
            Source = source,
            Duration = duration ?? TimeSpan.Zero
        };
    }

    public static DiagnosticResult<T> Cancelled(string source, TimeSpan? duration = null) => new()
    {
        Success = false,
        Status = DiagnosticStatus.Cancelled,
        ErrorCode = "E_CANCELLED",
        ErrorMessage = "Operation cancelled.",
        Source = source,
        Duration = duration ?? TimeSpan.Zero
    };

    public static DiagnosticResult<T> FromException(string source, Exception ex, TimeSpan? duration = null) => ex switch
    {
        UnauthorizedAccessException => Denied(source, ex.Message, "E_ACCESSDENIED", duration),
        OperationCanceledException => Cancelled(source, duration),
        TimeoutException => TimedOut(source, ex.Message, duration),
        PlatformNotSupportedException or NotSupportedException => Unsupported(source, ex.Message, duration),
        ManagementException mex when mex.ErrorCode == ManagementStatus.AccessDenied
            => Denied(source, mex.Message, $"WMI_{mex.ErrorCode}", duration),
        ManagementException mex when mex.ErrorCode == ManagementStatus.Timedout
            => TimedOut(source, mex.Message, duration),
        ManagementException mex when mex.ErrorCode is ManagementStatus.InvalidClass or ManagementStatus.InvalidNamespace or ManagementStatus.NotSupported
            => Unsupported(source, $"{mex.ErrorCode}: {mex.Message}", duration),
        ManagementException mex
            => Fail(source, mex.Message, $"WMI_{mex.ErrorCode}", duration),
        _ => Fail(source, ex.Message, ex.GetType().Name, duration)
    };
}

public sealed record DiagnosticLogEntry(
    DateTimeOffset Timestamp,
    LogSeverity Severity,
    string Source,
    string Message);

/// <summary>
/// Bounded, thread-safe structured diagnostic and administrative audit logger.
/// Writes to an in-memory ring buffer (max 500 entries) and rotates an optional local file at 2 MB.
/// </summary>
public static class DiagnosticLogger
{
    private const int MaxEntries = 500;
    private const long MaxLogFileBytes = 2 * 1024 * 1024;
    private static readonly object _lock = new();
    private static readonly LinkedList<DiagnosticLogEntry> _entries = new();
    private static readonly string _logDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WNTDC");
    private static readonly string _logPath = Path.Combine(_logDir, "wntdc-diagnostics.log");
    private static int _errorCount;
    private static int _auditCount;

    public static bool FileLoggingEnabled { get; set; } = true;
    public static string LogFilePath => _logPath;
    public static int ErrorCount => Volatile.Read(ref _errorCount);
    public static int AuditCount => Volatile.Read(ref _auditCount);

    public static void Log(LogSeverity severity, string source, string message)
    {
        var entry = new DiagnosticLogEntry(DateTimeOffset.Now, severity, source, message);
        if (severity == LogSeverity.Error) Interlocked.Increment(ref _errorCount);
        if (severity == LogSeverity.Audit) Interlocked.Increment(ref _auditCount);

        lock (_lock)
        {
            _entries.AddLast(entry);
            while (_entries.Count > MaxEntries)
                _entries.RemoveFirst();

            if (FileLoggingEnabled)
            {
                try
                {
                    Directory.CreateDirectory(_logDir);
                    if (File.Exists(_logPath) && new FileInfo(_logPath).Length >= MaxLogFileBytes)
                    {
                        var bak = _logPath + ".bak";
                        if (File.Exists(bak)) File.Delete(bak);
                        File.Move(_logPath, bak);
                    }
                    File.AppendAllText(_logPath,
                        $"{entry.Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{entry.Severity,-7}] [{entry.Source}] {entry.Message}{Environment.NewLine}",
                        Encoding.UTF8);
                }
                catch
                {
                    // Logging itself must never crash diagnostic flows; disable file output if unwritable.
                    FileLoggingEnabled = false;
                }
            }
        }
    }

    public static void AuditAction(string action, string target, bool ok, string detail, bool isElevated)
    {
        var role = isElevated ? "ELEVATED" : "STANDARD";
        var outcome = ok ? "OK" : "BLOCKED/FAILED";
        Log(LogSeverity.Audit, action, $"[{role}] [{outcome}] Target='{target}' | {detail}");
    }

    public static List<DiagnosticLogEntry> GetRecentEntries(LogSeverity? filter = null)
    {
        lock (_lock)
        {
            return (filter is null ? _entries : _entries.Where(e => e.Severity == filter.Value))
                .Reverse()
                .ToList();
        }
    }

    public static void ClearMemoryLog()
    {
        lock (_lock)
        {
            _entries.Clear();
            _errorCount = 0;
            _auditCount = 0;
        }
    }

    public static string FormatReport()
    {
        var sb = new StringBuilder();
        var entries = GetRecentEntries();
        sb.AppendLine($"WNTDC DIAGNOSTIC & AUDIT LOG ({entries.Count} entries | Errors: {ErrorCount} | Audits: {AuditCount})");
        sb.AppendLine($"Log File: {(FileLoggingEnabled ? _logPath : "In-memory only (file logging disabled)")}");
        sb.AppendLine(new string('-', 96));
        foreach (var e in entries)
            sb.AppendLine($"{e.Timestamp:HH:mm:ss.fff}  [{e.Severity,-7}]  {e.Source,-28}  {e.Message}");
        return sb.ToString();
    }
}

/// <summary>
/// Centralized least-privilege & read-only safety policy.
/// Defaults to read-only diagnostic mode so system-modifying actions require explicit unlock + confirmation.
/// </summary>
public static class SecurityPolicy
{
    private static int _readOnlyMode = 1; // default: ON (Read-Only)

    public static bool ReadOnlyMode
    {
        get => Volatile.Read(ref _readOnlyMode) == 1;
        set
        {
            var next = value ? 1 : 0;
            if (Interlocked.Exchange(ref _readOnlyMode, next) == next) return;
            DiagnosticLogger.Log(LogSeverity.Audit, "SecurityPolicy",
                value ? "Switched to READ-ONLY diagnostic mode." : "Unlocked WRITE/CONTROL operations (confirmation still required).");
        }
    }

    public static readonly HashSet<string> ProtectedServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs", "DcomLaunch", "RpcEptMapper", "LSM", "SamSs", "WinDefend",
        "EventLog", "PlugPlay", "BrokerInfrastructure", "Power", "CoreMessagingRegistrar",
        "ProfSvc", "CryptSvc", "BFE", "MpsSvc", "Schedule", "TermService", "gpsvc",
        "Dhcp", "Dnscache", "LanmanWorkstation", "SecurityHealthService", "WdNisSvc", "Winmgmt"
    };

    public static (bool Allowed, string Reason) CheckActionAllowed(string action, string target, bool requiresElevation, bool isElevated)
    {
        if (ReadOnlyMode)
        {
            var msg = $"[READ-ONLY] '{action}' on '{target}' blocked. Disable 'Read-Only' toggle in top bar to allow system-modifying actions.";
            DiagnosticLogger.AuditAction(action, target, false, msg, isElevated);
            return (false, msg);
        }
        if (requiresElevation && !isElevated)
        {
            var msg = $"[PRIVILEGE] '{action}' on '{target}' requires Administrator privileges (least-privilege enforced).";
            DiagnosticLogger.AuditAction(action, target, false, msg, isElevated);
            return (false, msg);
        }
        return (true, "");
    }
}

public readonly record struct TelemetrySample(
    DateTime TimestampUtc,
    double CpuPercent,
    double RamPercent,
    double CommitPercent,
    double? GpuPercent,
    double? VramPercent,
    double? DiskBusyPercent,
    double DiskIoKbs,
    double NetRxKbs,
    double NetTxKbs,
    double? TempCelsius,
    double? PowerWatts);

public sealed record TelemetrySeriesStats(
    double[] Values,
    double? Current,
    double? Average,
    double? Peak,
    double? Min,
    bool HasData);

/// <summary>
/// Bounded circular telemetry buffer holding up to 30 minutes of 1-second samples (1800 slots).
/// Fixed memory footprint (~180 KB) for long-running sessions. Nullable fields prevent unsupported
/// sensors (e.g., non-NVIDIA GPUs without temp/VRAM counters) from plotting misleading zero values.
/// </summary>
public sealed class TelemetryHistoryBuffer
{
    public const int MaxCapacity = 1800; // 30 minutes at 1s interval
    private readonly object _lock = new();
    private readonly TelemetrySample[] _ring = new TelemetrySample[MaxCapacity];
    private int _head;
    private int _count;

    public int Count { get { lock (_lock) return _count; } }

    public void Record(TelemetrySample sample)
    {
        lock (_lock)
        {
            _ring[_head] = sample;
            _head = (_head + 1) % MaxCapacity;
            if (_count < MaxCapacity) _count++;
        }
    }

    public List<TelemetrySample> GetWindow(TimeSpan window)
    {
        var cutoff = DateTime.UtcNow - window;
        lock (_lock)
        {
            var result = new List<TelemetrySample>(Math.Min(_count, 1800));
            var start = (_head - _count + MaxCapacity) % MaxCapacity;
            for (var i = 0; i < _count; i++)
            {
                var s = _ring[(start + i) % MaxCapacity];
                if (s.TimestampUtc >= cutoff)
                    result.Add(s);
            }
            return result;
        }
    }

    public TelemetrySeriesStats GetSeriesStats(TimeSpan window, Func<TelemetrySample, double?> selector, int maxPoints = 120)
    {
        var samples = GetWindow(window);
        var vals = new List<double>(samples.Count);
        foreach (var s in samples)
        {
            var v = selector(s);
            if (v.HasValue && double.IsFinite(v.Value))
                vals.Add(v.Value);
        }

        if (vals.Count == 0)
            return new TelemetrySeriesStats(Array.Empty<double>(), null, null, null, null, false);

        // Downsample smoothly for rendering without allocating large point arrays
        double[] plot;
        if (vals.Count <= maxPoints)
        {
            plot = vals.ToArray();
        }
        else
        {
            plot = new double[maxPoints];
            double step = (double)vals.Count / maxPoints;
            for (var i = 0; i < maxPoints; i++)
            {
                var from = (int)(i * step);
                var to = Math.Min(vals.Count, (int)((i + 1) * step));
                double sum = 0;
                int cnt = 0;
                for (var j = from; j < to; j++) { sum += vals[j]; cnt++; }
                plot[i] = cnt > 0 ? sum / cnt : vals[from];
            }
        }

        return new TelemetrySeriesStats(
            plot,
            vals[^1],
            vals.Average(),
            vals.Max(),
            vals.Min(),
            true);
    }
}

/// <summary>
/// Modular asynchronous sampling scheduler with independent per-module intervals,
/// non-overlapping SemaphoreSlim guards, and clean CancellationToken disposal.
/// </summary>
public sealed class SamplingScheduler : IDisposable
{
    private sealed class Job
    {
        public string Name { get; init; } = "";
        public TimeSpan Interval { get; set; }
        public Func<CancellationToken, Task> Work { get; init; } = _ => Task.CompletedTask;
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public CancellationTokenSource? Cts { get; set; }
        public Timer? Timer { get; set; }
        public int Stopped;
        public int InFlight;
        public int Disposed;
    }

    private readonly ConcurrentDictionary<string, Job> _jobs = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    public void Register(string name, TimeSpan interval, Func<CancellationToken, Task> work, bool runImmediately = false)
    {
        Stop(name);
        var cts = new CancellationTokenSource();
        var job = new Job { Name = name, Interval = interval, Work = work, Cts = cts };
        job.Timer = new Timer(_ => _ = ExecuteJobAsync(job), null,
            runImmediately ? TimeSpan.Zero : interval,
            interval);
        _jobs[name] = job;
    }

    public void UpdateInterval(string name, TimeSpan interval)
    {
        if (!_jobs.TryGetValue(name, out var job) || Volatile.Read(ref job.Stopped) != 0) return;
        job.Interval = interval;
        try { job.Timer?.Change(interval, interval); } catch (ObjectDisposedException) { }
    }

    public void TriggerNow(string name)
    {
        if (_jobs.TryGetValue(name, out var job) && Volatile.Read(ref job.Stopped) == 0)
            _ = ExecuteJobAsync(job);
    }

    private async Task ExecuteJobAsync(Job job)
    {
        if (_disposed || Volatile.Read(ref job.Stopped) != 0) return;
        Interlocked.Increment(ref job.InFlight);
        var acquired = false;
        try
        {
            if (Volatile.Read(ref job.Stopped) != 0 || job.Cts is null || job.Cts.IsCancellationRequested)
                return;
            acquired = job.Gate.Wait(0);
            if (!acquired) return; // Prevent overlapping refreshes!
            await job.Work(job.Cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception ex)
        {
            DiagnosticLogger.Log(LogSeverity.Error, $"Scheduler:{job.Name}", ex.Message);
        }
        finally
        {
            if (acquired)
            {
                try { job.Gate.Release(); } catch (ObjectDisposedException) { }
            }
            if (Interlocked.Decrement(ref job.InFlight) == 0 && Volatile.Read(ref job.Stopped) != 0)
                DisposeJobHandles(job);
        }
    }

    private static void DisposeJobHandles(Job job)
    {
        if (Interlocked.Exchange(ref job.Disposed, 1) != 0) return;
        try { job.Cts?.Dispose(); } catch { }
        try { job.Gate.Dispose(); } catch { }
    }

    public void Stop(string name)
    {
        if (!_jobs.TryRemove(name, out var job)) return;
        Volatile.Write(ref job.Stopped, 1);
        try { job.Timer?.Dispose(); } catch { }
        try { job.Cts?.Cancel(); } catch { }
        if (Volatile.Read(ref job.InFlight) == 0)
            DisposeJobHandles(job);
    }

    public void StopAll()
    {
        foreach (var key in _jobs.Keys.ToArray())
            Stop(key);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopAll();
    }
}

// =============================================================================
// SAFE NATIVE HANDLE & BUFFER WRAPPERS
// =============================================================================
internal sealed class SafeWin32Handle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeWin32Handle() : base(true) { }
    public SafeWin32Handle(IntPtr preexistingHandle) : base(true) { SetHandle(preexistingHandle); }

    protected override bool ReleaseHandle() => NativeMethods.CloseHandle(handle);
}

internal sealed class SafeScmHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeScmHandle() : base(true) { }
    public SafeScmHandle(IntPtr preexistingHandle) : base(true) { SetHandle(preexistingHandle); }

    protected override bool ReleaseHandle() => NativeMethods.CloseServiceHandle(handle);
}

internal sealed class SafePdhQueryHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafePdhQueryHandle() : base(true) { }
    public SafePdhQueryHandle(IntPtr preexistingHandle) : base(true) { SetHandle(preexistingHandle); }

    protected override bool ReleaseHandle() => NativeMethods.PdhCloseQuery(handle) == 0;
}

internal sealed class SafeHGlobalBuffer : IDisposable
{
    public IntPtr Pointer { get; private set; }
    public int Size { get; }

    public SafeHGlobalBuffer(int size)
    {
        if (size <= 0) throw new ArgumentOutOfRangeException(nameof(size));
        Pointer = Marshal.AllocHGlobal(size);
        Size = size;
    }

    public void Dispose()
    {
        if (Pointer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(Pointer);
            Pointer = IntPtr.Zero;
        }
    }
}
