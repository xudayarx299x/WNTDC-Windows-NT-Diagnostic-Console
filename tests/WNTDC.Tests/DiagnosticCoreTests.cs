using System.Runtime.InteropServices;
using WntdcNative;
using Xunit;

namespace WNTDC.Tests;

public sealed class DiagnosticCoreTests
{
    [Fact]
    public void DiagnosticResult_DistinguishesStatusesCorrectly()
    {
        var ok = DiagnosticResult<int>.Ok(42, "UnitTest", TimeSpan.FromMilliseconds(12));
        Assert.True(ok.Success);
        Assert.Equal(DiagnosticStatus.Success, ok.Status);
        Assert.Equal(42, ok.Data);
        Assert.Equal("UnitTest", ok.Source);

        var empty = DiagnosticResult<string>.Empty("UnitTest");
        Assert.True(empty.Success);
        Assert.Equal(DiagnosticStatus.Empty, empty.Status);
        Assert.Null(empty.Data);

        var denied = DiagnosticResult<string>.Denied("UnitTest", "Access denied");
        Assert.False(denied.Success);
        Assert.Equal(DiagnosticStatus.PermissionDenied, denied.Status);

        var unsupported = DiagnosticResult<double?>.Unsupported("UnitTest", "No sensor");
        Assert.False(unsupported.Success);
        Assert.Equal(DiagnosticStatus.Unsupported, unsupported.Status);
        Assert.Null(unsupported.Data);

        var fromUnauth = DiagnosticResult<int>.FromException("UnitTest", new UnauthorizedAccessException("nope"));
        Assert.Equal(DiagnosticStatus.PermissionDenied, fromUnauth.Status);

        var fromTimeout = DiagnosticResult<int>.FromException("UnitTest", new TimeoutException("slow"));
        Assert.Equal(DiagnosticStatus.Timeout, fromTimeout.Status);

        var fromNotSupported = DiagnosticResult<int>.FromException("UnitTest", new PlatformNotSupportedException("unsupported"));
        Assert.Equal(DiagnosticStatus.Unsupported, fromNotSupported.Status);
    }

    [Fact]
    public void SecurityPolicy_EnforcesReadOnlyDefaultAndLeastPrivilege()
    {
        DiagnosticLogger.FileLoggingEnabled = false;
        var original = SecurityPolicy.ReadOnlyMode;
        try
        {
            SecurityPolicy.ReadOnlyMode = true;
            var blockedReadOnly = SecurityPolicy.CheckActionAllowed("KillProcess", "notepad.exe", requiresElevation: false, isElevated: true);
            Assert.False(blockedReadOnly.Allowed);
            Assert.Contains("READ-ONLY", blockedReadOnly.Reason);

            SecurityPolicy.ReadOnlyMode = false;
            var blockedPriv = SecurityPolicy.CheckActionAllowed("SetDNS", "Ethernet", requiresElevation: true, isElevated: false);
            Assert.False(blockedPriv.Allowed);
            Assert.Contains("PRIVILEGE", blockedPriv.Reason);

            var allowed = SecurityPolicy.CheckActionAllowed("SetDNS", "Ethernet", requiresElevation: true, isElevated: true);
            Assert.True(allowed.Allowed);
            Assert.Contains("WinDefend", SecurityPolicy.ProtectedServices);
            Assert.Contains("RpcSs", SecurityPolicy.ProtectedServices);
        }
        finally
        {
            SecurityPolicy.ReadOnlyMode = original;
        }
    }

    [Fact]
    public void TelemetryHistoryBuffer_PreservesBoundsAndNullableSensors()
    {
        var buffer = new TelemetryHistoryBuffer();
        var now = DateTime.UtcNow;

        for (var i = 0; i < TelemetryHistoryBuffer.MaxCapacity + 250; i++)
        {
            buffer.Record(new TelemetrySample(
                TimestampUtc: now.AddSeconds(-(TelemetryHistoryBuffer.MaxCapacity + 250 - i)),
                CpuPercent: i % 100,
                RamPercent: 50,
                CommitPercent: 55,
                GpuPercent: i % 2 == 0 ? 40 : null,
                VramPercent: null,
                DiskBusyPercent: 10,
                DiskIoKbs: 512,
                NetRxKbs: 120,
                NetTxKbs: 40,
                TempCelsius: null,
                PowerWatts: null));
        }

        Assert.Equal(TelemetryHistoryBuffer.MaxCapacity, buffer.Count);

        var tempStats = buffer.GetSeriesStats(TimeSpan.FromMinutes(30), s => s.TempCelsius);
        Assert.False(tempStats.HasData);
        Assert.Null(tempStats.Current);
        Assert.Empty(tempStats.Values);

        var gpuStats = buffer.GetSeriesStats(TimeSpan.FromMinutes(30), s => s.GpuPercent, maxPoints: 60);
        Assert.True(gpuStats.HasData);
        Assert.Equal(40, gpuStats.Average);
        Assert.True(gpuStats.Values.Length <= 60);
    }

    [Fact]
    public async Task SamplingScheduler_PreventsOverlappingRunsAndStopsCleanly()
    {
        using var scheduler = new SamplingScheduler();
        var active = 0;
        var maxActive = 0;
        var executions = 0;

        scheduler.Register("overlap-test", TimeSpan.FromMilliseconds(20), async ct =>
        {
            var cur = Interlocked.Increment(ref active);
            int observed;
            do { observed = maxActive; } while (cur > observed && Interlocked.CompareExchange(ref maxActive, cur, observed) != observed);
            Interlocked.Increment(ref executions);
            await Task.Delay(120, ct);
            Interlocked.Decrement(ref active);
        }, runImmediately: true);

        await Task.Delay(260);
        scheduler.Stop("overlap-test");

        Assert.True(executions >= 1);
        Assert.Equal(1, maxActive);
    }

    [Fact]
    public void DiagnosticLogger_RingBufferStaysBounded()
    {
        DiagnosticLogger.FileLoggingEnabled = false;
        DiagnosticLogger.ClearMemoryLog();
        for (var i = 0; i < 650; i++)
            DiagnosticLogger.Log(LogSeverity.Info, "UnitTest", $"entry-{i}");

        var entries = DiagnosticLogger.GetRecentEntries();
        Assert.Equal(500, entries.Count);
        Assert.Equal("entry-649", entries[0].Message);
    }

    [Fact]
    public void NativeStructLayouts_MatchExpectedX64Abi()
    {
        Assert.Equal(64, Marshal.SizeOf<NativeMethods.MemoryStatusEx>());
        Assert.Equal(32, Marshal.SizeOf<NativeMethods.WinTrustFileInfo>());
        Assert.Equal(88, Marshal.SizeOf<NativeMethods.WinTrustData>());
    }
}
