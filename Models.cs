using System.ComponentModel;

namespace WntdcNative;

public sealed record KeyValueRow(string Label, string Value, string Category = "");

public sealed class AppEntry
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string ProcessName { get; set; } = "";
    public string Path { get; set; } = "";
    public string Status { get; set; } = "STOPPED";
    public bool IsRunning => Status == "RUNNING";
    public string Source { get; set; } = "Unknown";
    public string Category { get; set; } = "Application";
    public string Publisher { get; set; } = "";
    public bool IsExcluded { get; set; }
    public string ExclusionReason { get; set; } = "";
}

public sealed class ProcessRow
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public double CpuPercent { get; set; }
    public double MemoryMb { get; set; }
    public double PrivateMb { get; set; }
    public int Threads { get; set; }
    public int Handles { get; set; }
    public string FilePath { get; set; } = "";
    public bool IsProtected { get; set; }
}

public sealed class ModuleRow
{
    public string Name { get; set; } = "";
    public long SizeKb { get; set; }
    public string Version { get; set; } = "";
    public string Path { get; set; } = "";
}

public sealed class TcpConnectionRow
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string State { get; set; } = "";
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string FilePath { get; set; } = "";
    public bool IsExternal { get; set; }
    public string LocalEndpoint => $"{LocalAddress}:{LocalPort}";
    public string RemoteEndpoint => RemotePort > 0 ? $"{RemoteAddress}:{RemotePort}" : RemoteAddress;
}

public sealed class ArpRow
{
    public string IpAddress { get; set; } = "";
    public string MacAddress { get; set; } = "";
    public string Type { get; set; } = "";
    public uint InterfaceIndex { get; set; }
}

public sealed class DnsResultRow
{
    public string Name { get; set; } = "";
    public string Server { get; set; } = "";
    public double MedianMs { get; set; }
    public double MinMs { get; set; }
    public double MaxMs { get; set; }
    public string RCodeNote { get; set; } = "";
    public string Status { get; set; } = "";
    public bool Success { get; set; }
}

public sealed class AdapterRow
{
    public int IfIndex { get; set; }
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Status { get; set; } = "";
    public string IpAddress { get; set; } = "";
    public string Gateway { get; set; } = "";
    public string Dns { get; set; } = "";
    public string Mac { get; set; } = "";
    public string LinkSpeed { get; set; } = "";
    public int Mtu { get; set; }
    public bool DhcpEnabled { get; set; }
    public int PrefixLength { get; set; }
    public string SecondaryDns { get; set; } = "";
    public string DnsSuffix { get; set; } = "";
    public int Ipv6Count { get; set; }
    public bool HasLinkLocalIpv6 { get; set; }
    public override string ToString() => $"[{IfIndex}] {Name} — {Description}";
}

public sealed class ServiceRow
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string State { get; set; } = "";
    public string StartMode { get; set; } = "";
    public uint Pid { get; set; }
    public string Account { get; set; } = "";
    public string BinaryPath { get; set; } = "";
}

public sealed class DriverRow
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string State { get; set; } = "";
    public string StartMode { get; set; } = "";
    public string Provider { get; set; } = "";
    public string Version { get; set; } = "";
    public string Signed { get; set; } = "";
    public string Path { get; set; } = "";
    public int ErrorCode { get; set; }
}

public sealed class StartupRow
{
    public string Name { get; set; } = "";
    public string Command { get; set; } = "";
    public string Location { get; set; } = "";
    public string User { get; set; } = "";
    public string RegistryHive { get; set; } = "";
    public string RegistrySubKey { get; set; } = "";
    public bool CanToggle { get; set; }
    public bool IsEnabled { get; set; } = true;
}

public sealed class ScheduledTaskRow
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string State { get; set; } = "";
    public string Action { get; set; } = "";
    public string LastRunTime { get; set; } = "";
    public string NextRunTime { get; set; } = "";
    public bool Enabled { get; set; }
}

public sealed class FirewallRuleRow
{
    public string DisplayName { get; set; } = "";
    public string Direction { get; set; } = "";
    public string Action { get; set; } = "";
    public string Profile { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string LocalPorts { get; set; } = "";
    public string Program { get; set; } = "";
    public bool Enabled { get; set; }
}

public sealed class HotfixRow
{
    public string HotFixId { get; set; } = "";
    public string Description { get; set; } = "";
    public string InstalledOn { get; set; } = "";
    public string InstalledBy { get; set; } = "";
}

public sealed class VolumeRow
{
    public string Drive { get; set; } = "";
    public string Label { get; set; } = "";
    public string FileSystem { get; set; } = "";
    public double UsedGb { get; set; }
    public double FreeGb { get; set; }
    public double TotalGb { get; set; }
    public double UsedPercent { get; set; }
    public string Serial { get; set; } = "";
    public string DisplaySize => $"{UsedGb:0.0} / {TotalGb:0.0} GB ({FreeGb:0.0} GB free)";
}

public sealed class PhysicalDiskRow
{
    public string Id { get; set; } = "";
    public string FriendlyName { get; set; } = "";
    public string MediaType { get; set; } = "";
    public string BusType { get; set; } = "";
    public string HealthStatus { get; set; } = "";
    public string OperationalStatus { get; set; } = "";
    public string Capacity { get; set; } = "";
}

public sealed class HardwareRow
{
    public string Category { get; set; } = "";
    public string Name { get; set; } = "";
    public string Detail1 { get; set; } = "";
    public string Detail2 { get; set; } = "";
    public string Status { get; set; } = "";
}

public sealed class SmbShareRow
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Type { get; set; } = "";
    public string Description { get; set; } = "";
    public uint CurrentUses { get; set; }
}

public sealed class SmbSessionRow
{
    public string Client { get; set; } = "";
    public string User { get; set; } = "";
    public uint OpenFiles { get; set; }
    public uint ConnectedSeconds { get; set; }
    public uint IdleSeconds { get; set; }
}

public sealed class UserAccountRow
{
    public string Name { get; set; } = "";
    public bool Enabled { get; set; }
    public bool LockedOut { get; set; }
    public bool PasswordNeverExpires { get; set; }
    public string Privilege { get; set; } = "";
    public string Sid { get; set; } = "";
    public string Comment { get; set; } = "";
}

public sealed class PrivilegeRow
{
    public string Name { get; set; } = "";
    public string State { get; set; } = "";
}

public sealed class EventRow
{
    public DateTime TimeCreated { get; set; }
    public string Level { get; set; } = "";
    public int EventId { get; set; }
    public string Provider { get; set; } = "";
    public string LogName { get; set; } = "";
    public long? RecordId { get; set; }
    public string Message { get; set; } = "";
    public string Xml { get; set; } = "";
    public string TimeText => TimeCreated == DateTime.MinValue ? "Unknown" : TimeCreated.ToString("yyyy-MM-dd HH:mm:ss");
}

public sealed class CrashDumpRow
{
    public string Name { get; set; } = "";
    public string FullPath { get; set; } = "";
    public double SizeMb { get; set; }
    public DateTime Modified { get; set; }
    public string Format { get; set; } = "";
    public string Streams { get; set; } = "";
    public string DumpTimestamp { get; set; } = "";
    public string ModifiedText => Modified.ToString("yyyy-MM-dd HH:mm:ss");
}

public sealed class PdhSampleRow
{
    public string Counter { get; set; } = "";
    public double Average { get; set; }
    public double Peak { get; set; }
    public double Min { get; set; }
    public string Unit { get; set; } = "";
    public string Summary => $"Avg {Average:0.00}{Unit}  |  Peak {Peak:0.00}{Unit}";
}

public sealed class CpuCoreRow
{
    public string CoreLabel { get; set; } = "";
    public double LoadPercent { get; set; }
    public string Frequency { get; set; } = "";
}

public sealed class PcieSlotRow
{
    public string Designation { get; set; } = "";
    public string Status { get; set; } = "";
    public string Usage { get; set; } = "";
}

public sealed class UsbControllerRow
{
    public string Name { get; set; } = "";
    public string Status { get; set; } = "";
    public string PnpDeviceId { get; set; } = "";
}

public sealed class ToolRow
{
    public string Name { get; set; } = "";
    public string Status { get; set; } = "";
    public string Path { get; set; } = "";
    public string Description { get; set; } = "";
    public bool Found => Status == "FOUND";
}

public sealed class TempFileRow : INotifyPropertyChanged
{
    private bool _isSelected = true;
    public bool IsSelected
    {
        get => _isSelected;
        set { if (_isSelected != value) { _isSelected = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected))); } }
    }
    public string Name { get; set; } = "";
    public string FullPath { get; set; } = "";
    public long SizeBytes { get; set; }
    public double SizeMb => Math.Round(SizeBytes / 1048576.0, 2);
    public DateTime LastWrite { get; set; }
    public string ModifiedText => LastWrite.ToString("yyyy-MM-dd HH:mm");
    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class PowerPlanRow
{
    public string Guid { get; set; } = "";
    public string Name { get; set; } = "";
    public bool IsActive { get; set; }
    public string ActiveLabel => IsActive ? "ACTIVE" : "";
}

public sealed class ThermalZoneRow
{
    public string Instance { get; set; } = "";
    public double Celsius { get; set; }
    public string Status { get; set; } = "";
}

public sealed class GpuMetrics
{
    public bool Valid { get; set; }
    public string Vendor { get; set; } = "Unknown";
    public string AdapterName { get; set; } = "";
    public MetricOrigin Origin { get; set; } = MetricOrigin.Unavailable;
    public string Error { get; set; } = "";
    public string VramUsed { get; set; } = "N/A";
    public string VramTotal { get; set; } = "N/A";
    public string GpuLoad { get; set; } = "N/A";
    public string Temp { get; set; } = "N/A";
    public string Power { get; set; } = "N/A";
    public string CoreClock { get; set; } = "N/A";
    public string MemClock { get; set; } = "N/A";
    public string PState { get; set; } = "N/A";
    public double? LoadPercentValue { get; set; }
    public double? VramPercentValue { get; set; }
    public double? TempCelsiusValue { get; set; }
    public double? PowerWattsValue { get; set; }
}

public sealed class BatteryMetrics
{
    public bool HasBattery { get; set; }
    public double DesignCapacityMwh { get; set; }
    public double FullCapacityMwh { get; set; }
    public double HealthPercent { get; set; }
    public double WearPercent { get; set; }
    public double VoltageV { get; set; }
    public double ChargeRateW { get; set; }
    public string AcState { get; set; } = "N/A";
    public string PowerMode { get; set; } = "N/A";
    public int ChargePercent { get; set; } = -1;
    public string DeviceName { get; set; } = "";
    public List<ThermalZoneRow> ThermalZones { get; set; } = new();
}

public sealed class SecurityPosture
{
    public string SecureBoot { get; set; } = "Unavailable";
    public string Defender { get; set; } = "Unavailable";
    public string DefenderSignature { get; set; } = "N/A";
    public string DefenderTamper { get; set; } = "N/A";
    public string Firewall { get; set; } = "Unavailable";
    public string Vbs { get; set; } = "Unavailable";
    public string Hvci { get; set; } = "Unavailable";
    public string Tpm { get; set; } = "Unavailable";
}

public sealed class BinaryVerifyResult
{
    public bool Found { get; set; }
    public string Path { get; set; } = "";
    public string SizeText { get; set; } = "";
    public string Version { get; set; } = "";
    public string Product { get; set; } = "";
    public string Created { get; set; } = "";
    public string Modified { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Status { get; set; } = "";
    public string StatusDetail { get; set; } = "";
    public string Signer { get; set; } = "";
    public string Issuer { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public string ValidRange { get; set; } = "";
}

public sealed class BenchmarkResult
{
    public double CpuMs { get; set; }
    public double CpuAccumulator { get; set; }
    public double MemMs { get; set; }
    public double ThroughputMbPerSec { get; set; }
    public long Checksum { get; set; }
    public DateTime RanAt { get; set; } = DateTime.Now;
}

public sealed class CrashDumpAuditResult
{
    public string DebugInfoType { get; set; } = "N/A";
    public string MinidumpDir { get; set; } = "N/A";
    public string AutoReboot { get; set; } = "N/A";
    public string DedicatedDumpFile { get; set; } = "N/A";
    public string WinDbgPath { get; set; } = "";
    public List<CrashDumpRow> Dumps { get; set; } = new();
    public List<EventRow> BugcheckEvents { get; set; } = new();
}

public sealed record TopProcEntry(int Rank, string Name, int Pid, string MetricText, double SortValue);

public sealed class MemoryPressureLive
{
    public string PageFaultsPerSec { get; set; } = "0/s";
    public string PagesPerSec { get; set; } = "0/s";
    public string PageReadsPerSec { get; set; } = "0/s";
    public string CacheFaultsPerSec { get; set; } = "0/s";
    public string PagefilePeak { get; set; } = "N/A";
    public string PoolPaged { get; set; } = "N/A";
    public string PoolNonPaged { get; set; } = "N/A";
}

public sealed class SystemSnapshot
{
    public string OsEdition { get; set; } = "";
    public string EditionId { get; set; } = "";
    public string InstallDateText { get; set; } = "";
    public string OsVersionBuild { get; set; } = "";
    public string Architecture { get; set; } = "";
    public string FirmwareType { get; set; } = "UEFI";
    public string Privilege { get; set; } = "";
    public string HostUser { get; set; } = "";
    public string BootTimeText { get; set; } = "";
    public string Mainboard { get; set; } = "";
    public string SystemModel { get; set; } = "";
    public string BoardSerial { get; set; } = "";
    public string BiosVersion { get; set; } = "";
    public string SystemUuid { get; set; } = "";
    public bool HypervisorPresent { get; set; }
    public string CpuModel { get; set; } = "";
    public string CpuIdentifier { get; set; } = "";
    public string CpuTopology { get; set; } = "";
    public string CpuL1Cache { get; set; } = "";
    public string CpuCache { get; set; } = "";
    public string CpuClock { get; set; } = "";
    public string CpuBaseClock { get; set; } = "";
    public string CpuLiveClock { get; set; } = "";
    public string CpuPerfPercent { get; set; } = "";
    public string RamTotal { get; set; } = "";
    public string RamUsed { get; set; } = "";
    public double RamInstalledGb { get; set; }
    public double RamVisibleGb { get; set; }
    public double RamUsedGb { get; set; }
    public double RamFreeGb { get; set; }
    public double RamPercent { get; set; }
    public string CommitCharge { get; set; } = "";
    public string CommitPeak { get; set; } = "";
    public string SystemCache { get; set; } = "";
    public string KernelTotal { get; set; } = "";
    public string PageFaultsPerSec { get; set; } = "0/s";
    public string PagesPerSec { get; set; } = "0/s";
    public string PageReadsPerSec { get; set; } = "0/s";
    public string CacheFaultsPerSec { get; set; } = "0/s";
    public string DimmSlots { get; set; } = "";
    public string RamTypeLabel { get; set; } = "";
    public string KernelPoolPaged { get; set; } = "";
    public string KernelPoolNonPaged { get; set; } = "";
    public string Pagefile { get; set; } = "";
    public string PagefilePeak { get; set; } = "N/A";
    public string PrimaryGpu { get; set; } = "";
    public string SecondaryGpu { get; set; } = "";
    public string GpuDriver { get; set; } = "";
    public string Display { get; set; } = "";
    public string DiskSummary { get; set; } = "";
    public int PhysicalDiskCount { get; set; }
    public double PhysicalDiskTotalGb { get; set; }
    public double VolCUsedGb { get; set; }
    public double VolCTotalGb { get; set; }
    public double VolCFreeGb { get; set; }
    public double VolCPercent { get; set; }
    public string OtherVolumesSummary { get; set; } = "None";
    public string DiskIo { get; set; } = "";
    public string DiskIopsQueue { get; set; } = "";
    public string DiskBusyPercent { get; set; } = "0%";
    public string NetAdapter { get; set; } = "";
    public string NetMac { get; set; } = "N/A";
    public string NetPrimaryDns { get; set; } = "N/A";
    public string NetSecondaryDns { get; set; } = "";
    public string NetDnsSuffix { get; set; } = "";
    public string NetIpv6Summary { get; set; } = "IPv6: Off";
    public string NetIpGw { get; set; } = "";
    public string NetDnsMac { get; set; } = "";
    public string NetSpeed { get; set; } = "";
    public int NetIfIndex { get; set; }
    public int NetMtu { get; set; }
    public string NetDhcp { get; set; } = "N/A";
    public int NetPrefixLen { get; set; }
    public string NetRxKbs { get; set; } = "0 KB/s";
    public string NetTxKbs { get; set; } = "0 KB/s";
    public string PingLatency { get; set; } = "";
    public string KernelOps { get; set; } = "";
    public string ProcQueueLength { get; set; } = "0";
    public string InterruptsPerSec { get; set; } = "0/s";
    public string DpcPercent { get; set; } = "0%";
    public string PrivPercent { get; set; } = "0%";
    public string TcpSummary { get; set; } = "";
    public string TcpWaitSummary { get; set; } = "";
    public int TcpSynSentCount { get; set; }
    public int UdpEndpointCount { get; set; }
    public int ThirdPartyAppCount { get; set; }
    public int ProcessCount { get; set; }
    public uint HandleCount { get; set; }
    public uint ThreadCount { get; set; }
    public string ServicesSummary { get; set; } = "";
    public int ServicesAutoStoppedCount { get; set; }
    public string PowerSummary { get; set; } = "";
    public string SecureBoot { get; set; } = "";
    public string VbsHvci { get; set; } = "";
    public string TpmSummary { get; set; } = "";
    public string FirewallSummary { get; set; } = "";
    public string Defender { get; set; } = "";
    public string DefenderTamper { get; set; } = "N/A";
    public string HotfixSummary { get; set; } = "";
    public string ActivePowerScheme { get; set; } = "";
    public string GameMode { get; set; } = "";
    public string Hags { get; set; } = "";
    public List<TopProcEntry> TopCpu { get; set; } = new();
    public List<TopProcEntry> TopRam { get; set; } = new();
}
