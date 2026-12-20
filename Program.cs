using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Threading;

namespace QuickCleaner
{
    public class PresetRuleConfig
    {
        public string Id { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public List<string> ProcessNames { get; set; }
        public List<string> ServiceNames { get; set; }
        public string CommandLineKeyword { get; set; }
        public bool DefaultChecked { get; set; }
        public string SafeBadge { get; set; }
    }

    public class AppConfig
    {
        public static readonly string[] CoreProtectedProcesses = new string[]
        {
            "System", "Idle", "Registry", "MemCompression", "Memory Compression",
            "smss", "csrss", "wininit", "services", "lsass", "svchost", "winlogon",
            "dwm", "sihost", "taskhostw", "ctfmon", "conhost",
            "RuntimeBroker", "StartMenuExperienceHost", "ShellExperienceHost",
            "dllhost", "WmiPrvSE", "audiodg",
            "MsMpEng", "NisSrv", "SecurityHealthService",
            "explorer", "QuickCleaner"
        };

        public List<string> ProtectedProcesses { get; set; }
        public List<PresetRuleConfig> PresetRules { get; set; }
        public string AntigravityExePath { get; set; }
        public double HighCpuThresholdPercent { get; set; }
        public bool ConfigLoadFailed { get; set; }
        public string ConfigLoadError { get; set; }

        public AppConfig()
        {
            ProtectedProcesses = new List<string>(CoreProtectedProcesses);
            PresetRules = new List<PresetRuleConfig>();
            AntigravityExePath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"Programs\antigravity\Antigravity.exe");
            HighCpuThresholdPercent = 65.0;
        }

        public void EnsureCoreProtectedProcesses()
        {
            if (ProtectedProcesses == null) ProtectedProcesses = new List<string>();
            HashSet<string> existing = new HashSet<string>(ProtectedProcesses, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < CoreProtectedProcesses.Length; i++)
            {
                if (existing.Add(CoreProtectedProcesses[i]))
                {
                    ProtectedProcesses.Add(CoreProtectedProcesses[i]);
                }
            }
        }
    }

    public class PresetItemModel
    {
        public string Id { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public string SafeBadge { get; set; }
        public bool DefaultChecked { get; set; }
        public bool IsChecked { get; set; }
        public bool IsLossless { get; set; }
        public bool IsSystemAction { get; set; }
        public double DetectedRamMb { get; set; }
        public int DetectedCount { get; set; }
        public string StatusText { get; set; }
        public PresetRuleConfig Rule { get; set; }
        public List<int> MatchedPids { get; set; }
        public CheckBox UiCheckBox { get; set; }

        public PresetItemModel()
        {
            MatchedPids = new List<int>();
        }
    }

    public class ProcessGroupModel
    {
        public string Name { get; set; }
        public int Count { get; set; }
        public double TotalRamMb { get; set; }
        public double CpuPercent { get; set; }
        public bool IsChecked { get; set; }
        public List<int> Pids { get; set; }
        public CheckBox UiCheckBox { get; set; }

        public ProcessGroupModel()
        {
            Pids = new List<int>();
        }
    }

    public class SystemTelemetry
    {
        public TimeSpan Uptime { get; set; }
        public double TotalRamGb { get; set; }
        public double AvailableRamGb { get; set; }
        public double UsedRamGb { get; set; }
        public int RamPercent { get; set; }
        public int ExplorerHandles { get; set; }
        public double ExplorerRamMb { get; set; }
        public double DwmRamMb { get; set; }
        public double AntigravityRamMb { get; set; }
        public int AntigravityCount { get; set; }
        public int TempFileCount { get; set; }
        public double TempFileMb { get; set; }
    }

    public class ScanResult
    {
        public SystemTelemetry Telemetry { get; set; }
        public List<PresetItemModel> Presets { get; set; }
        public List<ProcessGroupModel> ProcessGroups { get; set; }

        public ScanResult()
        {
            Telemetry = new SystemTelemetry();
            Presets = new List<PresetItemModel>();
            ProcessGroups = new List<ProcessGroupModel>();
        }
    }

    internal static class NativeMethods
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        public struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll")]
        public static extern ulong GetTickCount64();

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EmptyWorkingSet(IntPtr hProcess);

        [DllImport("ntdll.dll")]
        public static extern int NtSetSystemInformation(int SystemInformationClass, ref int SystemInformation, int SystemInformationLength);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, [MarshalAs(UnmanagedType.Bool)] bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, int BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public int PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct INPUT
        {
            public uint type;
            public INPUTUNION U;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct INPUTUNION
        {
            [FieldOffset(0)] public MOUSEINPUT mi;
            [FieldOffset(0)] public KEYBDINPUT ki;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct MOUSEINPUT
        {
            public int dx;
            public int dy;
            public uint mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct KEYBDINPUT
        {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        public const uint INPUT_KEYBOARD = 1;
        public const uint KEYEVENTF_KEYUP = 0x0002;
        public const ushort VK_LWIN = 0x5B;
        public const ushort VK_LCONTROL = 0xA2;
        public const ushort VK_LSHIFT = 0xA0;
        public const ushort VK_B = 0x42;

        public static bool EnablePrivilege(string privilegeName)
        {
            IntPtr hToken = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(Process.GetCurrentProcess().Handle, 0x0020 | 0x0008, out hToken))
                {
                    return false;
                }
                LUID luid;
                if (!LookupPrivilegeValue(null, privilegeName, out luid))
                {
                    return false;
                }
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Luid = luid;
                tp.Attributes = 0x00000002;
                return AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hToken != IntPtr.Zero) CloseHandle(hToken);
            }
        }

        public static void TriggerGraphicsDriverReset()
        {
            INPUT[] inputs = new INPUT[8];
            ushort[] keys = new ushort[] { VK_LWIN, VK_LCONTROL, VK_LSHIFT, VK_B };
            for (int i = 0; i < 4; i++)
            {
                inputs[i].type = INPUT_KEYBOARD;
                inputs[i].U.ki.wVk = keys[i];
                inputs[i].U.ki.dwFlags = 0;
            }
            for (int i = 0; i < 4; i++)
            {
                inputs[4 + i].type = INPUT_KEYBOARD;
                inputs[4 + i].U.ki.wVk = keys[3 - i];
                inputs[4 + i].U.ki.dwFlags = KEYEVENTF_KEYUP;
            }
            SendInput((uint)inputs.Length, inputs, Marshal.SizeOf(typeof(INPUT)));
        }
    }

    public class MainWindow : Window
    {
        private readonly string _configPath;
        private readonly string _statePath;
        private AppConfig _config;
        private ScanResult _lastScan;
        private bool _isBusy;
        private bool _isRendering;

        private TextBlock _lblAdminBadge;
        private TextBlock _lblUptime;
        private TextBlock _lblRam;
        private ProgressBar _barRam;
        private TextBlock _lblExplorer;
        private TextBlock _lblDwm;

        private StackPanel _presetPanel;
        private StackPanel _processPanel;
        private TextBlock _lblSelectionSummary;
        private TextBlock _lblAntigravityInfo;
        private TextBox _txtLog;

        private Button _btnRefresh;
        private Button _btnEditConfig;
        private Button _btnGpuReset;
        private Button _btnRestartAntigravity;
        private Button _btnSelectLossless;
        private Button _btnClearAll;
        private Button _btnCleanNow;

        private static readonly Brush BgWindow = FreezeBrush(Color.FromRgb(13, 17, 23));
        private static readonly Brush BgCard = FreezeBrush(Color.FromRgb(22, 27, 34));
        private static readonly Brush BgRow = FreezeBrush(Color.FromRgb(28, 33, 41));
        private static readonly Brush BorderSubtle = FreezeBrush(Color.FromRgb(48, 54, 61));
        private static readonly Brush TextPrimary = FreezeBrush(Color.FromRgb(240, 246, 252));
        private static readonly Brush TextSecondary = FreezeBrush(Color.FromRgb(139, 148, 158));
        private static readonly Brush AccentCyan = FreezeBrush(Color.FromRgb(56, 189, 248));
        private static readonly Brush AccentEmerald = FreezeBrush(Color.FromRgb(16, 185, 129));
        private static readonly Brush AccentAmber = FreezeBrush(Color.FromRgb(245, 158, 11));
        private static readonly Brush AccentRed = FreezeBrush(Color.FromRgb(239, 68, 68));
        private static readonly Brush BadgeBgGreen = FreezeBrush(Color.FromArgb(40, 16, 185, 129));
        private static readonly Brush BadgeBgAmber = FreezeBrush(Color.FromArgb(40, 245, 158, 11));
        private static readonly Brush BadgeBgGray = FreezeBrush(Color.FromArgb(45, 139, 148, 158));

        public MainWindow(string configPath)
        {
            _configPath = configPath;
            string dir = Path.GetDirectoryName(configPath);
            _statePath = Path.Combine(string.IsNullOrEmpty(dir) ? "." : dir, "selection_state.json");
            _config = LoadConfig(configPath);
            InitializeThemeAndUi();
        }

        private static SolidColorBrush FreezeBrush(Color c)
        {
            SolidColorBrush b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }

        public static bool IsAdministrator()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal principal = new WindowsPrincipal(id);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        public static AppConfig LoadConfig(string path)
        {
            AppConfig cfg = new AppConfig();
            try
            {
                string effectivePath = path;
                if (!File.Exists(effectivePath))
                {
                    string dir = Path.GetDirectoryName(path);
                    string fallback = Path.Combine(string.IsNullOrEmpty(dir) ? "." : dir, "config.example.json");
                    if (File.Exists(fallback)) effectivePath = fallback;
                }
                if (File.Exists(effectivePath))
                {
                    string json = File.ReadAllText(effectivePath, Encoding.UTF8);
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    AppConfig parsed = ser.Deserialize<AppConfig>(json);
                    if (parsed != null)
                    {
                        if (parsed.ProtectedProcesses != null) cfg.ProtectedProcesses = parsed.ProtectedProcesses;
                        if (parsed.PresetRules != null) cfg.PresetRules = parsed.PresetRules;
                        if (!string.IsNullOrEmpty(parsed.AntigravityExePath)) cfg.AntigravityExePath = parsed.AntigravityExePath;
                        if (parsed.HighCpuThresholdPercent > 0) cfg.HighCpuThresholdPercent = parsed.HighCpuThresholdPercent;
                    }
                    else
                    {
                        cfg.ConfigLoadFailed = true;
                        cfg.ConfigLoadError = "配置文件内容为空或格式无效：" + effectivePath;
                    }
                }
            }
            catch (Exception ex)
            {
                cfg.ConfigLoadFailed = true;
                cfg.ConfigLoadError = "配置文件解析失败：" + ex.Message;
            }
            cfg.EnsureCoreProtectedProcesses();
            return cfg;
        }

        private void ApplyDarkStyles()
        {
            string xaml =
                "<ResourceDictionary xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\" xmlns:x=\"http://schemas.microsoft.com/winfx/2006/xaml\">" +
                "  <Style TargetType=\"Button\">" +
                "    <Setter Property=\"Background\" Value=\"#21262D\"/>" +
                "    <Setter Property=\"Foreground\" Value=\"#F0F6FC\"/>" +
                "    <Setter Property=\"BorderBrush\" Value=\"#30363D\"/>" +
                "    <Setter Property=\"BorderThickness\" Value=\"1\"/>" +
                "    <Setter Property=\"Padding\" Value=\"12,6\"/>" +
                "    <Setter Property=\"Cursor\" Value=\"Hand\"/>" +
                "    <Setter Property=\"Template\">" +
                "      <Setter.Value>" +
                "        <ControlTemplate TargetType=\"Button\">" +
                "          <Border x:Name=\"bd\" Background=\"{TemplateBinding Background}\" BorderBrush=\"{TemplateBinding BorderBrush}\" BorderThickness=\"{TemplateBinding BorderThickness}\" CornerRadius=\"6\" Padding=\"{TemplateBinding Padding}\">" +
                "            <ContentPresenter HorizontalAlignment=\"Center\" VerticalAlignment=\"Center\"/>" +
                "          </Border>" +
                "          <ControlTemplate.Triggers>" +
                "            <Trigger Property=\"IsMouseOver\" Value=\"True\">" +
                "              <Setter TargetName=\"bd\" Property=\"Opacity\" Value=\"0.88\"/>" +
                "            </Trigger>" +
                "            <Trigger Property=\"IsPressed\" Value=\"True\">" +
                "              <Setter TargetName=\"bd\" Property=\"Opacity\" Value=\"0.72\"/>" +
                "            </Trigger>" +
                "            <Trigger Property=\"IsEnabled\" Value=\"False\">" +
                "              <Setter TargetName=\"bd\" Property=\"Opacity\" Value=\"0.45\"/>" +
                "            </Trigger>" +
                "          </ControlTemplate.Triggers>" +
                "        </ControlTemplate>" +
                "      </Setter.Value>" +
                "    </Setter>" +
                "  </Style>" +
                "  <Style TargetType=\"CheckBox\">" +
                "    <Setter Property=\"Foreground\" Value=\"#F0F6FC\"/>" +
                "    <Setter Property=\"Cursor\" Value=\"Hand\"/>" +
                "    <Setter Property=\"VerticalContentAlignment\" Value=\"Center\"/>" +
                "    <Setter Property=\"Template\">" +
                "      <Setter.Value>" +
                "        <ControlTemplate TargetType=\"CheckBox\">" +
                "          <StackPanel Orientation=\"Horizontal\" VerticalAlignment=\"Center\">" +
                "            <Border x:Name=\"box\" Width=\"20\" Height=\"20\" CornerRadius=\"4\" Background=\"#0D1117\" BorderBrush=\"#484F58\" BorderThickness=\"1.5\" Margin=\"0,0,10,0\" VerticalAlignment=\"Center\">" +
                "              <Path x:Name=\"tick\" Data=\"M 3.5,10 L 8,14.5 L 16,5.5\" Stroke=\"#0D1117\" StrokeThickness=\"2.4\" StrokeStartLineCap=\"Round\" StrokeEndLineCap=\"Round\" Visibility=\"Collapsed\"/>" +
                "            </Border>" +
                "            <ContentPresenter VerticalAlignment=\"Center\"/>" +
                "          </StackPanel>" +
                "          <ControlTemplate.Triggers>" +
                "            <Trigger Property=\"IsChecked\" Value=\"True\">" +
                "              <Setter TargetName=\"box\" Property=\"Background\" Value=\"#38BDF8\"/>" +
                "              <Setter TargetName=\"box\" Property=\"BorderBrush\" Value=\"#38BDF8\"/>" +
                "              <Setter TargetName=\"tick\" Property=\"Visibility\" Value=\"Visible\"/>" +
                "            </Trigger>" +
                "            <Trigger Property=\"IsMouseOver\" Value=\"True\">" +
                "              <Setter TargetName=\"box\" Property=\"BorderBrush\" Value=\"#38BDF8\"/>" +
                "            </Trigger>" +
                "          </ControlTemplate.Triggers>" +
                "        </ControlTemplate>" +
                "      </Setter.Value>" +
                "    </Setter>" +
                "  </Style>" +
                "  <Style TargetType=\"ScrollBar\">" +
                "    <Setter Property=\"Width\" Value=\"8\"/>" +
                "    <Setter Property=\"Background\" Value=\"Transparent\"/>" +
                "    <Setter Property=\"Template\">" +
                "      <Setter.Value>" +
                "        <ControlTemplate TargetType=\"ScrollBar\">" +
                "          <Grid Background=\"Transparent\">" +
                "            <Track x:Name=\"PART_Track\" IsDirectionReversed=\"True\">" +
                "              <Track.Thumb>" +
                "                <Thumb>" +
                "                  <Thumb.Template>" +
                "                    <ControlTemplate TargetType=\"Thumb\">" +
                "                      <Border Background=\"#30363D\" CornerRadius=\"4\" Margin=\"1\"/>" +
                "                    </ControlTemplate>" +
                "                  </Thumb.Template>" +
                "                </Thumb>" +
                "              </Track.Thumb>" +
                "            </Track>" +
                "          </Grid>" +
                "        </ControlTemplate>" +
                "      </Setter.Value>" +
                "    </Setter>" +
                "  </Style>" +
                "</ResourceDictionary>";

            ResourceDictionary rd = (ResourceDictionary)XamlReader.Parse(xaml);
            this.Resources.MergedDictionaries.Add(rd);
        }

        private Border CreateCard(UIElement child, Thickness margin, Thickness padding)
        {
            Border b = new Border();
            b.Background = BgCard;
            b.BorderBrush = BorderSubtle;
            b.BorderThickness = new Thickness(1);
            b.CornerRadius = new CornerRadius(10);
            b.Margin = margin;
            b.Padding = padding;
            b.Child = child;
            return b;
        }

        private Border CreateMetricTile(string label, out TextBlock valueBlock, ProgressBar optionalBar)
        {
            StackPanel sp = new StackPanel();
            TextBlock lbl = new TextBlock();
            lbl.Text = label;
            lbl.Foreground = TextSecondary;
            lbl.FontSize = 13.5;
            sp.Children.Add(lbl);

            valueBlock = new TextBlock();
            valueBlock.Text = "--";
            valueBlock.Foreground = TextPrimary;
            valueBlock.FontSize = 18.5;
            valueBlock.FontWeight = FontWeights.SemiBold;
            valueBlock.Margin = new Thickness(0, 3, 0, 0);
            sp.Children.Add(valueBlock);

            if (optionalBar != null)
            {
                sp.Children.Add(optionalBar);
            }

            return CreateCard(sp, new Thickness(0, 0, 10, 0), new Thickness(12, 9, 12, 9));
        }

        private void InitializeThemeAndUi()
        {
            this.Title = "系统加速清理台 · QuickCleaner";
            this.Width = 1180;
            this.Height = 820;
            this.MinWidth = 980;
            this.MinHeight = 680;
            this.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            this.Background = BgWindow;
            this.Foreground = TextPrimary;
            this.FontFamily = new FontFamily("Microsoft YaHei UI");
            this.FontSize = 14;

            ApplyDarkStyles();

            Grid root = new Grid();
            root.Margin = new Thickness(16);
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(125) });

            // Row 0: Header
            Grid header = new Grid();
            header.Margin = new Thickness(0, 0, 0, 12);
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titlePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            TextBlock titleText = new TextBlock
            {
                Text = "⚡ 系统加速清理台 · QuickCleaner",
                FontSize = 22,
                FontWeight = FontWeights.Bold,
                Foreground = TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            };
            titlePanel.Children.Add(titleText);

            _lblAdminBadge = new TextBlock
            {
                Text = IsAdministrator() ? "管理员模式" : "普通模式",
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = IsAdministrator() ? AccentEmerald : AccentAmber,
                VerticalAlignment = VerticalAlignment.Center
            };
            Border adminPill = new Border
            {
                Background = IsAdministrator() ? BadgeBgGreen : BadgeBgAmber,
                BorderBrush = IsAdministrator() ? AccentEmerald : AccentAmber,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(12, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _lblAdminBadge
            };
            titlePanel.Children.Add(adminPill);
            Grid.SetColumn(titlePanel, 0);
            header.Children.Add(titlePanel);

            StackPanel topActions = new StackPanel { Orientation = Orientation.Horizontal };
            _btnRefresh = new Button { Content = "🔄 刷新扫描", Margin = new Thickness(0, 0, 8, 0), FontSize = 14.5 };
            _btnEditConfig = new Button { Content = "⚙ 编辑规则 (config.json)", FontSize = 14.5 };
            _btnRefresh.Click += async delegate { await RefreshScanAsync(); };
            _btnEditConfig.Click += delegate { OpenConfigFile(); };
            topActions.Children.Add(_btnRefresh);
            topActions.Children.Add(_btnEditConfig);
            Grid.SetColumn(topActions, 1);
            header.Children.Add(topActions);

            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // Row 1: Telemetry 4 tiles
            Grid tiles = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            for (int i = 0; i < 4; i++)
            {
                tiles.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            _barRam = new ProgressBar
            {
                Minimum = 0,
                Maximum = 100,
                Height = 5,
                Margin = new Thickness(0, 5, 0, 0),
                Background = BgWindow,
                Foreground = AccentCyan,
                BorderThickness = new Thickness(0)
            };

            Border t0 = CreateMetricTile("连续开机时长", out _lblUptime, null);
            Border t1 = CreateMetricTile("物理内存占用", out _lblRam, _barRam);
            Border t2 = CreateMetricTile("Explorer 句柄 / 内存", out _lblExplorer, null);
            Border t3 = CreateMetricTile("DWM 桌面合成内存", out _lblDwm, null);
            t3.Margin = new Thickness(0);

            Grid.SetColumn(t0, 0);
            Grid.SetColumn(t1, 1);
            Grid.SetColumn(t2, 2);
            Grid.SetColumn(t3, 3);
            tiles.Children.Add(t0);
            tiles.Children.Add(t1);
            tiles.Children.Add(t2);
            tiles.Children.Add(t3);

            Grid.SetRow(tiles, 1);
            root.Children.Add(tiles);

            // Row 2: Main 2-column grid
            Grid mainGrid = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            mainGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.12, GridUnitType.Star) });
            mainGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            mainGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });

            // Left column: Preset Checklist + GPU/UI First Aid
            Grid leftCol = new Grid();
            leftCol.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            leftCol.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Grid presetWrapper = new Grid();
            presetWrapper.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            presetWrapper.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            TextBlock presetHeader = new TextBlock
            {
                Text = "一键预设清理（自动记住上次勾选 · 已锁定保护核心系统与白名单服务）",
                FontSize = 16,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentCyan,
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid.SetRow(presetHeader, 0);
            presetWrapper.Children.Add(presetHeader);

            ScrollViewer presetScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            _presetPanel = new StackPanel();
            presetScroll.Content = _presetPanel;
            Grid.SetRow(presetScroll, 1);
            presetWrapper.Children.Add(presetScroll);

            Border presetCard = CreateCard(presetWrapper, new Thickness(0, 0, 0, 10), new Thickness(12));
            Grid.SetRow(presetCard, 0);
            leftCol.Children.Add(presetCard);

            // GPU & UI First Aid card
            StackPanel aidPanel = new StackPanel();
            TextBlock aidTitle = new TextBlock
            {
                Text = "图形与 UI 流畅度急救（针对切换侧边栏 / 浏览卡顿）",
                FontSize = 15.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentAmber,
                Margin = new Thickness(0, 0, 0, 8)
            };
            aidPanel.Children.Add(aidTitle);

            Grid aidButtons = new Grid();
            aidButtons.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            aidButtons.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            aidButtons.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnGpuReset = new Button
            {
                Content = "🖥 重置核显渲染缓冲\n(Win+Ctrl+Shift+B · 不关软件)",
                FontSize = 14,
                Background = BgRow,
                BorderBrush = AccentCyan,
                Padding = new Thickness(8, 8, 8, 8)
            };
            _btnGpuReset.Click += delegate { RunGpuReset(); };
            Grid.SetColumn(_btnGpuReset, 0);
            aidButtons.Children.Add(_btnGpuReset);

            StackPanel agBtnContent = new StackPanel();
            agBtnContent.Children.Add(new TextBlock { Text = "🚀 彻底重启 Antigravity", FontSize = 14, HorizontalAlignment = HorizontalAlignment.Center });
            _lblAntigravityInfo = new TextBlock { Text = "释放渲染进程缓存（保留 agy 守护）", FontSize = 12.5, Foreground = TextSecondary, HorizontalAlignment = HorizontalAlignment.Center };
            agBtnContent.Children.Add(_lblAntigravityInfo);

            _btnRestartAntigravity = new Button
            {
                Content = agBtnContent,
                Background = BgRow,
                BorderBrush = AccentAmber,
                Padding = new Thickness(8, 6, 8, 6)
            };
            _btnRestartAntigravity.Click += async delegate { await RestartAntigravityAsync(); };
            Grid.SetColumn(_btnRestartAntigravity, 2);
            aidButtons.Children.Add(_btnRestartAntigravity);

            aidPanel.Children.Add(aidButtons);
            Border aidCard = CreateCard(aidPanel, new Thickness(0), new Thickness(12));
            Grid.SetRow(aidCard, 1);
            leftCol.Children.Add(aidCard);

            Grid.SetColumn(leftCol, 0);
            mainGrid.Children.Add(leftCol);

            // Right column: Live Process Leaderboard
            Grid rightWrapper = new Grid();
            rightWrapper.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightWrapper.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            TextBlock procHeader = new TextBlock
            {
                Text = "实时后台进程排行 · 手动勾选结束（≥ 20 MB，已排除保护项）",
                FontSize = 16,
                FontWeight = FontWeights.SemiBold,
                Foreground = AccentCyan,
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid.SetRow(procHeader, 0);
            rightWrapper.Children.Add(procHeader);

            ScrollViewer procScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            _processPanel = new StackPanel();
            procScroll.Content = _processPanel;
            Grid.SetRow(procScroll, 1);
            rightWrapper.Children.Add(procScroll);

            Border rightCard = CreateCard(rightWrapper, new Thickness(0), new Thickness(12));
            Grid.SetColumn(rightCard, 2);
            mainGrid.Children.Add(rightCard);

            Grid.SetRow(mainGrid, 2);
            root.Children.Add(mainGrid);

            // Row 3: Action Bar
            Grid actionBar = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            actionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            actionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            actionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel quickSelect = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _btnSelectLossless = new Button { Content = "全选无损预设", FontSize = 14, Margin = new Thickness(0, 0, 8, 0) };
            _btnClearAll = new Button { Content = "清空所有勾选", FontSize = 14 };
            _btnSelectLossless.Click += delegate { SelectLosslessPresets(); };
            _btnClearAll.Click += delegate { ClearAllSelections(); };
            quickSelect.Children.Add(_btnSelectLossless);
            quickSelect.Children.Add(_btnClearAll);
            Grid.SetColumn(quickSelect, 0);
            actionBar.Children.Add(quickSelect);

            _lblSelectionSummary = new TextBlock
            {
                Text = "正在扫描系统状态...",
                Foreground = TextSecondary,
                FontSize = 14.5,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(14, 0, 14, 0)
            };
            Grid.SetColumn(_lblSelectionSummary, 1);
            actionBar.Children.Add(_lblSelectionSummary);

            _btnCleanNow = new Button
            {
                Content = "⚡ 一键清理勾选项",
                FontSize = 16.5,
                FontWeight = FontWeights.Bold,
                Background = AccentEmerald,
                Foreground = BgWindow,
                BorderBrush = AccentEmerald,
                Padding = new Thickness(22, 9, 22, 9)
            };
            _btnCleanNow.Click += async delegate { await ExecuteCleanAsync(); };
            Grid.SetColumn(_btnCleanNow, 2);
            actionBar.Children.Add(_btnCleanNow);

            Grid.SetRow(actionBar, 3);
            root.Children.Add(actionBar);

            // Row 4: Log Box
            _txtLog = new TextBox
            {
                IsReadOnly = true,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                TextWrapping = TextWrapping.Wrap,
                Background = BgCard,
                Foreground = TextSecondary,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontSize = 13.5,
                FontFamily = new FontFamily("Consolas, Microsoft YaHei UI")
            };
            Grid.SetRow(_txtLog, 4);
            root.Children.Add(_txtLog);

            this.Content = root;
            this.Loaded += async delegate
            {
                AppendLog("QuickCleaner 已就绪，正在执行首次后台扫描...");
                await RefreshScanAsync();
            };
        }

        private void AppendLog(string msg)
        {
            string line = string.Format("[{0}] {1}", DateTime.Now.ToString("HH:mm:ss"), msg);
            if (_txtLog.Text.Length > 0) _txtLog.AppendText(Environment.NewLine);
            _txtLog.AppendText(line);
            _txtLog.ScrollToEnd();
        }

        private void SetBusy(bool busy)
        {
            _isBusy = busy;
            _btnRefresh.IsEnabled = !busy;
            _btnCleanNow.IsEnabled = !busy;
            _btnRestartAntigravity.IsEnabled = !busy;
            _btnGpuReset.IsEnabled = !busy;
        }

        public static ScanResult PerformSystemScan(AppConfig config)
        {
            ScanResult res = new ScanResult();

            // Telemetry: Uptime & Memory
            ulong ms = NativeMethods.GetTickCount64();
            res.Telemetry.Uptime = TimeSpan.FromMilliseconds(ms);

            NativeMethods.MEMORYSTATUSEX mem = new NativeMethods.MEMORYSTATUSEX();
            mem.dwLength = (uint)Marshal.SizeOf(typeof(NativeMethods.MEMORYSTATUSEX));
            if (NativeMethods.GlobalMemoryStatusEx(ref mem))
            {
                res.Telemetry.TotalRamGb = mem.ullTotalPhys / 1073741824.0;
                res.Telemetry.AvailableRamGb = mem.ullAvailPhys / 1073741824.0;
                res.Telemetry.UsedRamGb = res.Telemetry.TotalRamGb - res.Telemetry.AvailableRamGb;
                res.Telemetry.RamPercent = (int)mem.dwMemoryLoad;
            }

            // Sample CPU over ~400ms
            Process[] allProcs = Process.GetProcesses();
            Dictionary<int, double> cpuStart = new Dictionary<int, double>();
            for (int i = 0; i < allProcs.Length; i++)
            {
                try
                {
                    cpuStart[allProcs[i].Id] = allProcs[i].TotalProcessorTime.TotalMilliseconds;
                }
                catch { }
            }

            DateTime t0 = DateTime.UtcNow;
            Thread.Sleep(380);
            double elapsedMs = Math.Max(1.0, (DateTime.UtcNow - t0).TotalMilliseconds);

            Process[] afterProcs = Process.GetProcesses();
            Dictionary<int, double> cpuPctByPid = new Dictionary<int, double>();
            for (int i = 0; i < afterProcs.Length; i++)
            {
                Process p = afterProcs[i];
                try
                {
                    double startMs;
                    if (cpuStart.TryGetValue(p.Id, out startMs))
                    {
                        double delta = p.TotalProcessorTime.TotalMilliseconds - startMs;
                        double pct = (delta / elapsedMs) * 100.0;
                        if (pct < 0) pct = 0;
                        cpuPctByPid[p.Id] = pct;
                    }
                }
                catch { }
            }

            // WMI command line map (needed for CommandLineKeyword rules like mineru)
            Dictionary<int, string> cmdLines = new Dictionary<int, string>();
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            object cmdObj = obj["CommandLine"];
                            if (cmdObj != null) cmdLines[pid] = cmdObj.ToString();
                        }
                        catch { }
                    }
                }
            }
            catch { }

            // Telemetry for Explorer, DWM, Antigravity
            for (int i = 0; i < afterProcs.Length; i++)
            {
                Process p = afterProcs[i];
                try
                {
                    string pname = p.ProcessName;
                    double mb = p.WorkingSet64 / 1048576.0;
                    if (string.Equals(pname, "explorer", StringComparison.OrdinalIgnoreCase))
                    {
                        res.Telemetry.ExplorerHandles += p.HandleCount;
                        res.Telemetry.ExplorerRamMb += mb;
                    }
                    else if (string.Equals(pname, "dwm", StringComparison.OrdinalIgnoreCase))
                    {
                        res.Telemetry.DwmRamMb += mb;
                    }
                    else if (string.Equals(pname, "Antigravity", StringComparison.OrdinalIgnoreCase))
                    {
                        res.Telemetry.AntigravityRamMb += mb;
                        res.Telemetry.AntigravityCount++;
                    }
                }
                catch { }
            }

            // Temp folder stats (> 12h old)
            try
            {
                string tempDir = Path.GetTempPath();
                DateTime cutoff = DateTime.Now.AddHours(-12);
                DirectoryInfo di = new DirectoryInfo(tempDir);
                FileInfo[] files = di.GetFiles("*", SearchOption.TopDirectoryOnly);
                for (int i = 0; i < files.Length; i++)
                {
                    try
                    {
                        if (files[i].LastWriteTime < cutoff)
                        {
                            res.Telemetry.TempFileCount++;
                            res.Telemetry.TempFileMb += files[i].Length / 1048576.0;
                        }
                    }
                    catch { }
                }
            }
            catch { }

            // Build Preset Items from config.json
            for (int r = 0; r < config.PresetRules.Count; r++)
            {
                PresetRuleConfig rule = config.PresetRules[r];
                PresetItemModel item = new PresetItemModel();
                item.Id = rule.Id;
                item.Title = rule.Title;
                item.Description = rule.Description;
                item.SafeBadge = string.IsNullOrEmpty(rule.SafeBadge) ? "按需清理" : rule.SafeBadge;
                item.DefaultChecked = rule.DefaultChecked;
                item.IsChecked = rule.DefaultChecked;
                item.IsLossless = (item.SafeBadge.IndexOf("无损", StringComparison.Ordinal) >= 0);
                item.Rule = rule;

                HashSet<string> targetNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (rule.ProcessNames != null)
                {
                    for (int k = 0; k < rule.ProcessNames.Count; k++) targetNames.Add(rule.ProcessNames[k]);
                }

                for (int i = 0; i < afterProcs.Length; i++)
                {
                    Process p = afterProcs[i];
                    try
                    {
                        bool match = targetNames.Contains(p.ProcessName);
                        if (!match && !string.IsNullOrEmpty(rule.CommandLineKeyword))
                        {
                            string cmd;
                            if (cmdLines.TryGetValue(p.Id, out cmd) &&
                                cmd.IndexOf(rule.CommandLineKeyword, StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                match = true;
                            }
                        }
                        if (match)
                        {
                            item.MatchedPids.Add(p.Id);
                            item.DetectedCount++;
                            item.DetectedRamMb += p.WorkingSet64 / 1048576.0;
                        }
                    }
                    catch { }
                }

                item.StatusText = item.DetectedCount > 0
                    ? string.Format("运行中: {0} 个进程 · {1:N1} MB", item.DetectedCount, item.DetectedRamMb)
                    : "当前未运行";
                res.Presets.Add(item);
            }

            // Built-in: Memory trim & Standby purge
            PresetItemModel memItem = new PresetItemModel();
            memItem.Id = "__memory_trim__";
            memItem.Title = "深度整理物理内存 (WorkingSet + Standby 缓存)";
            memItem.Description = "压缩非关键进程工作集并清空系统 Standby 备用列表，释放可用内存";
            memItem.SafeBadge = "无损推荐";
            memItem.DefaultChecked = true;
            memItem.IsChecked = true;
            memItem.IsLossless = true;
            memItem.IsSystemAction = true;
            memItem.StatusText = string.Format("当前已用 {0:N1} / {1:N1} GB ({2}%)", res.Telemetry.UsedRamGb, res.Telemetry.TotalRamGb, res.Telemetry.RamPercent);
            res.Presets.Add(memItem);

            // Built-in: Temp files
            PresetItemModel tempItem = new PresetItemModel();
            tempItem.Id = "__temp_clean__";
            tempItem.Title = "清理系统临时缓存 (%TEMP% 超过 12 小时的文件)";
            tempItem.Description = "自动跳过正在占用的文件，安全清理陈旧临时安装包与日志";
            tempItem.SafeBadge = "无损推荐";
            tempItem.DefaultChecked = true;
            tempItem.IsChecked = true;
            tempItem.IsLossless = true;
            tempItem.IsSystemAction = true;
            tempItem.DetectedRamMb = res.Telemetry.TempFileMb;
            tempItem.StatusText = res.Telemetry.TempFileCount > 0
                ? string.Format("可清理: {0} 个文件 · {1:N1} MB", res.Telemetry.TempFileCount, res.Telemetry.TempFileMb)
                : "当前临时目录较干净";
            res.Presets.Add(tempItem);

            // Built-in: High CPU anomaly detection
            HashSet<string> protectedSet = new HashSet<string>(config.ProtectedProcesses, StringComparer.OrdinalIgnoreCase);
            PresetItemModel highCpuItem = new PresetItemModel();
            highCpuItem.Id = "__high_cpu__";
            highCpuItem.Title = string.Format("异常高 CPU 进程清理 (单核占用 ≥ {0:N0}%)", config.HighCpuThresholdPercent);
            highCpuItem.Description = "检测疑似卡死或空转的后台进程（清理前会弹窗二次确认）";
            highCpuItem.SafeBadge = "按需清理";
            highCpuItem.DefaultChecked = false;
            highCpuItem.IsChecked = false;
            highCpuItem.IsLossless = false;

            List<string> highCpuNames = new List<string>();
            for (int i = 0; i < afterProcs.Length; i++)
            {
                Process p = afterProcs[i];
                try
                {
                    if (p.Id <= 4) continue;
                    if (protectedSet.Contains(p.ProcessName)) continue;
                    if (string.Equals(p.ProcessName, "Antigravity", StringComparison.OrdinalIgnoreCase)) continue;
                    double pct;
                    if (cpuPctByPid.TryGetValue(p.Id, out pct) && pct >= config.HighCpuThresholdPercent)
                    {
                        highCpuItem.MatchedPids.Add(p.Id);
                        highCpuItem.DetectedCount++;
                        highCpuItem.DetectedRamMb += p.WorkingSet64 / 1048576.0;
                        highCpuNames.Add(string.Format("{0}({1:N0}%)", p.ProcessName, pct));
                    }
                }
                catch { }
            }
            highCpuItem.StatusText = highCpuItem.DetectedCount > 0
                ? "发现异常: " + string.Join(", ", highCpuNames.ToArray())
                : "当前无异常高占用进程";
            res.Presets.Add(highCpuItem);

            // Built-in: Restart Explorer
            PresetItemModel expItem = new PresetItemModel();
            expItem.Id = "__restart_explorer__";
            expItem.Title = "重启 Windows 资源管理器 (explorer.exe)";
            expItem.Description = "释放长期累积的任务栏与桌面句柄（桌面会闪一下，不关闭已开软件）";
            expItem.SafeBadge = "按需清理";
            expItem.DefaultChecked = false;
            expItem.IsChecked = false;
            expItem.IsLossless = false;
            expItem.IsSystemAction = true;
            expItem.StatusText = string.Format("当前: {0:N0} 句柄 · {1:N1} MB", res.Telemetry.ExplorerHandles, res.Telemetry.ExplorerRamMb);
            res.Presets.Add(expItem);

            // Build right-column grouped process leaderboard (>= 20 MB, excluding protected & Antigravity)
            Dictionary<string, ProcessGroupModel> groupMap = new Dictionary<string, ProcessGroupModel>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < afterProcs.Length; i++)
            {
                Process p = afterProcs[i];
                try
                {
                    if (p.Id <= 4) continue;
                    if (protectedSet.Contains(p.ProcessName)) continue;
                    if (string.Equals(p.ProcessName, "Antigravity", StringComparison.OrdinalIgnoreCase)) continue;

                    ProcessGroupModel gm;
                    if (!groupMap.TryGetValue(p.ProcessName, out gm))
                    {
                        gm = new ProcessGroupModel();
                        gm.Name = p.ProcessName;
                        groupMap[p.ProcessName] = gm;
                    }
                    gm.Count++;
                    gm.TotalRamMb += p.WorkingSet64 / 1048576.0;
                    double pct;
                    if (cpuPctByPid.TryGetValue(p.Id, out pct)) gm.CpuPercent += pct;
                    gm.Pids.Add(p.Id);
                }
                catch { }
            }

            List<ProcessGroupModel> allGroups = new List<ProcessGroupModel>(groupMap.Values);
            allGroups.Sort(delegate(ProcessGroupModel a, ProcessGroupModel b)
            {
                return b.TotalRamMb.CompareTo(a.TotalRamMb);
            });

            for (int i = 0; i < allGroups.Count && res.ProcessGroups.Count < 40; i++)
            {
                if (allGroups[i].TotalRamMb >= 20.0)
                {
                    res.ProcessGroups.Add(allGroups[i]);
                }
            }

            for (int i = 0; i < allProcs.Length; i++) { try { allProcs[i].Dispose(); } catch { } }
            for (int i = 0; i < afterProcs.Length; i++) { try { afterProcs[i].Dispose(); } catch { } }

            return res;
        }

        private async Task RefreshScanAsync()
        {
            if (_isBusy) return;
            SetBusy(true);
            _lblSelectionSummary.Text = "正在扫描系统进程与内存...";
            try
            {
                _config = LoadConfig(_configPath);
                ScanResult scan = await Task.Run(delegate { return PerformSystemScan(_config); });
                _lastScan = scan;
                RenderScanResult(scan);
                AppendLog(string.Format("扫描完成：开机 {0}天{1}小时 | 可用内存 {2:N1} GB | 预设 {3} 项 | 进程榜 {4} 组",
                    scan.Telemetry.Uptime.Days, scan.Telemetry.Uptime.Hours,
                    scan.Telemetry.AvailableRamGb, scan.Presets.Count, scan.ProcessGroups.Count));
            }
            catch (Exception ex)
            {
                AppendLog("扫描失败: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void RenderScanResult(ScanResult scan)
        {
            _lblUptime.Text = string.Format("{0} 天 {1} 小时 {2} 分",
                scan.Telemetry.Uptime.Days, scan.Telemetry.Uptime.Hours, scan.Telemetry.Uptime.Minutes);

            _lblRam.Text = string.Format("{0:N1} / {1:N1} GB ({2}%)",
                scan.Telemetry.UsedRamGb, scan.Telemetry.TotalRamGb, scan.Telemetry.RamPercent);
            _barRam.Value = scan.Telemetry.RamPercent;
            _barRam.Foreground = scan.Telemetry.RamPercent >= 85 ? AccentRed : (scan.Telemetry.RamPercent >= 70 ? AccentAmber : AccentCyan);

            _lblExplorer.Text = string.Format("{0:N0} 句柄 · {1:N0} MB", scan.Telemetry.ExplorerHandles, scan.Telemetry.ExplorerRamMb);
            _lblDwm.Text = string.Format("{0:N0} MB", scan.Telemetry.DwmRamMb);

            _lblAntigravityInfo.Text = scan.Telemetry.AntigravityCount > 0
                ? string.Format("当前 {0} 个进程 · {1:N0} MB（保留 agy 守护）", scan.Telemetry.AntigravityCount, scan.Telemetry.AntigravityRamMb)
                : "Antigravity 当前未运行";

            // Render presets (restore saved selection state if present)
            _isRendering = true;
            Dictionary<string, bool> savedState = LoadSelectionState(_statePath);
            _presetPanel.Children.Clear();
            for (int i = 0; i < scan.Presets.Count; i++)
            {
                PresetItemModel item = scan.Presets[i];
                bool savedChecked;
                if (savedState.TryGetValue(item.Id, out savedChecked))
                {
                    item.IsChecked = savedChecked;
                }

                Border row = new Border
                {
                    Background = BgRow,
                    BorderBrush = BorderSubtle,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(7),
                    Padding = new Thickness(10, 8, 10, 8),
                    Margin = new Thickness(0, 0, 4, 7)
                };

                Grid g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                CheckBox cb = new CheckBox { IsChecked = item.IsChecked, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 2, 0, 0) };
                item.UiCheckBox = cb;
                cb.Checked += delegate { item.IsChecked = true; SaveSelectionState(); UpdateSelectionSummary(); };
                cb.Unchecked += delegate { item.IsChecked = false; SaveSelectionState(); UpdateSelectionSummary(); };
                Grid.SetColumn(cb, 0);
                g.Children.Add(cb);

                StackPanel textCol = new StackPanel();
                textCol.Children.Add(new TextBlock { Text = item.Title, FontSize = 15.5, FontWeight = FontWeights.SemiBold, Foreground = TextPrimary, TextWrapping = TextWrapping.Wrap });
                textCol.Children.Add(new TextBlock { Text = item.Description, FontSize = 13.5, Foreground = TextSecondary, Margin = new Thickness(0, 3, 0, 3), TextWrapping = TextWrapping.Wrap });

                bool hasActive = item.DetectedCount > 0 || item.IsSystemAction;
                textCol.Children.Add(new TextBlock
                {
                    Text = item.StatusText,
                    FontSize = 13.5,
                    Foreground = item.DetectedCount > 0 ? AccentCyan : TextSecondary
                });
                Grid.SetColumn(textCol, 1);
                g.Children.Add(textCol);

                Border badge = new Border
                {
                    Background = !hasActive && !item.IsSystemAction ? BadgeBgGray : (item.IsLossless ? BadgeBgGreen : BadgeBgAmber),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(8, 3, 8, 3),
                    VerticalAlignment = VerticalAlignment.Top,
                    Margin = new Thickness(8, 0, 0, 0),
                    Child = new TextBlock
                    {
                        Text = item.SafeBadge,
                        FontSize = 12.5,
                        Foreground = !hasActive && !item.IsSystemAction ? TextSecondary : (item.IsLossless ? AccentEmerald : AccentAmber)
                    }
                };
                Grid.SetColumn(badge, 2);
                g.Children.Add(badge);

                row.Child = g;
                _presetPanel.Children.Add(row);
            }

            // Render Process Leaderboard
            _processPanel.Children.Clear();
            for (int i = 0; i < scan.ProcessGroups.Count; i++)
            {
                ProcessGroupModel gm = scan.ProcessGroups[i];
                Border row = new Border
                {
                    Background = BgRow,
                    BorderBrush = BorderSubtle,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(6),
                    Padding = new Thickness(10, 6, 10, 6),
                    Margin = new Thickness(0, 0, 4, 5)
                };

                Grid g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(86) });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(106) });

                CheckBox cb = new CheckBox
                {
                    IsChecked = gm.IsChecked,
                    Content = string.Format("{0}  (x{1})", gm.Name, gm.Count),
                    FontSize = 14.5
                };
                gm.UiCheckBox = cb;
                cb.Checked += delegate { gm.IsChecked = true; UpdateSelectionSummary(); };
                cb.Unchecked += delegate { gm.IsChecked = false; UpdateSelectionSummary(); };
                Grid.SetColumn(cb, 0);
                g.Children.Add(cb);

                TextBlock cpuTxt = new TextBlock
                {
                    Text = gm.CpuPercent >= 1.0 ? string.Format("CPU {0:N0}%", gm.CpuPercent) : "",
                    FontSize = 13.5,
                    Foreground = gm.CpuPercent >= _config.HighCpuThresholdPercent ? AccentRed : TextSecondary,
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Right
                };
                Grid.SetColumn(cpuTxt, 1);
                g.Children.Add(cpuTxt);

                TextBlock ramTxt = new TextBlock
                {
                    Text = string.Format("{0:N1} MB", gm.TotalRamMb),
                    FontSize = 14.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = gm.TotalRamMb >= 1000 ? AccentAmber : TextPrimary,
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Right
                };
                Grid.SetColumn(ramTxt, 2);
                g.Children.Add(ramTxt);

                row.Child = g;
                _processPanel.Children.Add(row);
            }

            _isRendering = false;
            UpdateSelectionSummary();
        }

        private static Dictionary<string, bool> LoadSelectionState(string statePath)
        {
            Dictionary<string, bool> dict = new Dictionary<string, bool>(StringComparer.Ordinal);
            try
            {
                if (File.Exists(statePath))
                {
                    string json = File.ReadAllText(statePath, Encoding.UTF8);
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    Dictionary<string, bool> parsed = ser.Deserialize<Dictionary<string, bool>>(json);
                    if (parsed != null)
                    {
                        foreach (KeyValuePair<string, bool> kv in parsed)
                        {
                            dict[kv.Key] = kv.Value;
                        }
                    }
                }
            }
            catch
            {
            }
            return dict;
        }

        private void SaveSelectionState()
        {
            if (_isRendering || _lastScan == null || string.IsNullOrEmpty(_statePath)) return;
            try
            {
                Dictionary<string, bool> state = new Dictionary<string, bool>(StringComparer.Ordinal);
                for (int i = 0; i < _lastScan.Presets.Count; i++)
                {
                    PresetItemModel p = _lastScan.Presets[i];
                    if (!string.IsNullOrEmpty(p.Id))
                    {
                        state[p.Id] = p.IsChecked;
                    }
                }
                JavaScriptSerializer ser = new JavaScriptSerializer();
                string json = ser.Serialize(state);
                File.WriteAllText(_statePath, json, Encoding.UTF8);
            }
            catch
            {
            }
        }

        private void UpdateSelectionSummary()
        {
            if (_lastScan == null) return;
            int selectedCount = 0;
            double estMb = 0;
            bool hasMemTrim = false;

            for (int i = 0; i < _lastScan.Presets.Count; i++)
            {
                PresetItemModel p = _lastScan.Presets[i];
                if (p.IsChecked)
                {
                    selectedCount++;
                    if (p.Id == "__memory_trim__") hasMemTrim = true;
                    else estMb += p.DetectedRamMb;
                }
            }
            for (int i = 0; i < _lastScan.ProcessGroups.Count; i++)
            {
                ProcessGroupModel g = _lastScan.ProcessGroups[i];
                if (g.IsChecked)
                {
                    selectedCount++;
                    estMb += g.TotalRamMb;
                }
            }

            string memNote = hasMemTrim ? " + 深度内存整理" : "";
            _lblSelectionSummary.Text = string.Format("已选 {0} 项 · 预计直接释放进程/缓存 {1:N1} MB{2}", selectedCount, estMb, memNote);
        }

        private void SelectLosslessPresets()
        {
            if (_lastScan == null) return;
            _isRendering = true;
            for (int i = 0; i < _lastScan.Presets.Count; i++)
            {
                PresetItemModel p = _lastScan.Presets[i];
                if (p.IsLossless && p.UiCheckBox != null)
                {
                    p.UiCheckBox.IsChecked = true;
                }
            }
            _isRendering = false;
            SaveSelectionState();
            UpdateSelectionSummary();
        }

        private void ClearAllSelections()
        {
            if (_lastScan == null) return;
            _isRendering = true;
            for (int i = 0; i < _lastScan.Presets.Count; i++)
            {
                if (_lastScan.Presets[i].UiCheckBox != null) _lastScan.Presets[i].UiCheckBox.IsChecked = false;
            }
            for (int i = 0; i < _lastScan.ProcessGroups.Count; i++)
            {
                if (_lastScan.ProcessGroups[i].UiCheckBox != null) _lastScan.ProcessGroups[i].UiCheckBox.IsChecked = false;
            }
            _isRendering = false;
            SaveSelectionState();
            UpdateSelectionSummary();
        }

        private void OpenConfigFile()
        {
            try
            {
                if (!File.Exists(_configPath))
                {
                    string dir = Path.GetDirectoryName(_configPath);
                    string examplePath = Path.Combine(string.IsNullOrEmpty(dir) ? "." : dir, "config.example.json");
                    if (File.Exists(examplePath))
                    {
                        File.Copy(examplePath, _configPath, false);
                        AppendLog("未找到本地 config.json，已从 config.example.json 自动创建。");
                    }
                }
                Process.Start(new ProcessStartInfo("notepad.exe", "\"" + _configPath + "\"") { UseShellExecute = true });
                AppendLog("已打开 config.json，修改保存后点击「刷新扫描」即可生效。");
            }
            catch (Exception ex)
            {
                AppendLog("打开配置文件失败: " + ex.Message);
            }
        }

        private void RunGpuReset()
        {
            try
            {
                NativeMethods.TriggerGraphicsDriverReset();
                AppendLog("已触发 Windows 核显与 DWM 渲染缓冲热重置 (Win+Ctrl+Shift+B)。");
            }
            catch (Exception ex)
            {
                AppendLog("触发显卡重置失败: " + ex.Message);
            }
        }

        private async Task RestartAntigravityAsync()
        {
            if (_isBusy) return;
            MessageBoxResult confirm = MessageBox.Show(
                "将关闭所有 Antigravity.exe 界面与渲染进程以释放 GPU/内存缓存，并在 1.5 秒后自动重新打开。\n\n（会严格保留 agy 后台远程守护服务；请确认当前没有正在进行的本地编辑提示框。）",
                "确认重启 Antigravity",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (confirm != MessageBoxResult.Yes) return;

            SetBusy(true);
            bool shouldRefresh = false;
            try
            {
                int killed = await Task.Run(delegate
                {
                    int count = 0;
                    Process[] procs = Process.GetProcessesByName("Antigravity");
                    for (int i = 0; i < procs.Length; i++)
                    {
                        try { procs[i].Kill(); count++; } catch { }
                        try { procs[i].Dispose(); } catch { }
                    }
                    Thread.Sleep(1500);
                    return count;
                });

                AppendLog(string.Format("已结束 {0} 个 Antigravity 进程（agy 守护已保留），正在以普通用户权限重新启动...", killed));
                if (File.Exists(_config.AntigravityExePath))
                {
                    // Launch via explorer.exe so it runs with standard desktop user token instead of inheriting Admin elevation.
                    Process.Start("explorer.exe", "\"" + _config.AntigravityExePath + "\"");
                }
                else
                {
                    AppendLog("未找到 Antigravity.exe: " + _config.AntigravityExePath);
                }
                shouldRefresh = true;
            }
            catch (Exception ex)
            {
                AppendLog("重启 Antigravity 失败: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
            if (shouldRefresh) await RefreshScanAsync();
        }

        private async Task ExecuteCleanAsync()
        {
            if (_isBusy || _lastScan == null) return;

            if (_config.ConfigLoadFailed)
            {
                string err = string.IsNullOrEmpty(_config.ConfigLoadError)
                    ? "配置文件解析失败，为避免误操作已中止清理。请修复 config.json 后点击刷新扫描。"
                    : _config.ConfigLoadError + "（为安全起见已阻止清理）";
                AppendLog(err);
                MessageBox.Show(err, "配置错误", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            // Check if high-CPU anomaly item is checked and ask confirmation
            bool confirmHighCpu = false;
            for (int i = 0; i < _lastScan.Presets.Count; i++)
            {
                PresetItemModel p = _lastScan.Presets[i];
                if (p.Id == "__high_cpu__" && p.IsChecked && p.MatchedPids.Count > 0)
                {
                    confirmHighCpu = true;
                    break;
                }
            }

            if (confirmHighCpu)
            {
                MessageBoxResult res = MessageBox.Show(
                    "您勾选了「异常高 CPU 进程清理」。如果其中包含 Excel / Word 等文档程序，强行结束前请先确认已保存重要文件！\n\n是否继续清理？",
                    "高 CPU 进程清理确认",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (res != MessageBoxResult.Yes) return;
            }

            SetBusy(true);
            bool shouldRefresh = false;
            try
            {
                NativeMethods.MEMORYSTATUSEX beforeMem = new NativeMethods.MEMORYSTATUSEX();
                beforeMem.dwLength = (uint)Marshal.SizeOf(typeof(NativeMethods.MEMORYSTATUSEX));
                NativeMethods.GlobalMemoryStatusEx(ref beforeMem);

                List<string> logs = await Task.Run(delegate { return RunCleanWorker(_lastScan); });
                for (int i = 0; i < logs.Count; i++) AppendLog(logs[i]);

                NativeMethods.MEMORYSTATUSEX afterMem = new NativeMethods.MEMORYSTATUSEX();
                afterMem.dwLength = (uint)Marshal.SizeOf(typeof(NativeMethods.MEMORYSTATUSEX));
                NativeMethods.GlobalMemoryStatusEx(ref afterMem);

                double deltaGb = ((double)afterMem.ullAvailPhys - (double)beforeMem.ullAvailPhys) / 1073741824.0;
                AppendLog(string.Format("清理全部完成！释放/回收物理可用内存: {0:+0.00;-0.00;0.00} GB（当前可用 {1:N2} GB）",
                    deltaGb, afterMem.ullAvailPhys / 1073741824.0));
                shouldRefresh = true;
            }
            catch (Exception ex)
            {
                AppendLog("执行清理异常: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
            if (shouldRefresh) await RefreshScanAsync();
        }

        private List<string> RunCleanWorker(ScanResult scan)
        {
            List<string> logs = new List<string>();
            if (_config.ConfigLoadFailed)
            {
                string err = string.IsNullOrEmpty(_config.ConfigLoadError)
                    ? "配置文件解析失败，为避免误操作已中止清理。"
                    : _config.ConfigLoadError + "（已阻止清理）";
                logs.Add(err);
                return logs;
            }

            _config.EnsureCoreProtectedProcesses();
            HashSet<string> protectedSet = new HashSet<string>(_config.ProtectedProcesses, StringComparer.OrdinalIgnoreCase);

            // 1. Preset rules & special actions
            for (int i = 0; i < scan.Presets.Count; i++)
            {
                PresetItemModel item = scan.Presets[i];
                if (!item.IsChecked) continue;

                if (item.Rule != null)
                {
                    if (item.Rule.ServiceNames != null)
                    {
                        for (int s = 0; s < item.Rule.ServiceNames.Count; s++)
                        {
                            string svcName = item.Rule.ServiceNames[s];
                            try
                            {
                                using (ServiceController sc = new ServiceController(svcName))
                                {
                                    if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
                                    {
                                        sc.Stop();
                                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(5));
                                        logs.Add("已停止服务: " + svcName);
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                logs.Add(string.Format("停止服务 {0} 跳过/失败: {1}", svcName, ex.Message));
                            }
                        }
                    }

                    int killed = KillPids(item.MatchedPids, protectedSet);
                    if (killed > 0)
                    {
                        logs.Add(string.Format("已清理 [{0}]：{1} 个进程（约 {2:N1} MB）", item.Title, killed, item.DetectedRamMb));
                    }
                    else if (item.Rule.ServiceNames == null || item.Rule.ServiceNames.Count == 0)
                    {
                        logs.Add(string.Format("跳过 [{0}]：当前无运行进程", item.Title));
                    }
                }
                else if (item.Id == "__high_cpu__")
                {
                    int killed = KillPids(item.MatchedPids, protectedSet);
                    logs.Add(string.Format("已结束异常高 CPU 进程：{0} 个", killed));
                }
                else if (item.Id == "__temp_clean__")
                {
                    int deleted = 0;
                    double freedMb = 0;
                    try
                    {
                        string tempDir = Path.GetTempPath();
                        DateTime cutoff = DateTime.Now.AddHours(-12);
                        DirectoryInfo di = new DirectoryInfo(tempDir);
                        FileInfo[] files = di.GetFiles("*", SearchOption.TopDirectoryOnly);
                        for (int f = 0; f < files.Length; f++)
                        {
                            try
                            {
                                if (files[f].LastWriteTime < cutoff)
                                {
                                    long len = files[f].Length;
                                    files[f].Delete();
                                    deleted++;
                                    freedMb += len / 1048576.0;
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                    logs.Add(string.Format("已清理 %TEMP% 缓存：{0} 个文件（释放 {1:N1} MB）", deleted, freedMb));
                }
                else if (item.Id == "__restart_explorer__")
                {
                    try
                    {
                        Process[] exps = Process.GetProcessesByName("explorer");
                        for (int e = 0; e < exps.Length; e++)
                        {
                            try { exps[e].Kill(); } catch { }
                            try { exps[e].Dispose(); } catch { }
                        }
                        Thread.Sleep(1500);
                        if (Process.GetProcessesByName("explorer").Length == 0)
                        {
                            Process.Start("explorer.exe");
                        }
                        logs.Add("已重启 Windows 资源管理器 (explorer.exe)。");
                    }
                    catch (Exception ex)
                    {
                        logs.Add("重启 explorer.exe 失败: " + ex.Message);
                    }
                }
            }

            // 2. Manual process groups
            for (int i = 0; i < scan.ProcessGroups.Count; i++)
            {
                ProcessGroupModel gm = scan.ProcessGroups[i];
                if (!gm.IsChecked) continue;
                int killed = KillPids(gm.Pids, protectedSet);
                logs.Add(string.Format("已结束手动勾选项 [{0}]：{1} 个进程（约 {2:N1} MB）", gm.Name, killed, gm.TotalRamMb));
            }

            // 3. Memory trim & standby purge (run last so newly freed pages are reclaimed cleanly)
            for (int i = 0; i < scan.Presets.Count; i++)
            {
                if (scan.Presets[i].Id == "__memory_trim__" && scan.Presets[i].IsChecked)
                {
                    NativeMethods.EnablePrivilege("SeDebugPrivilege");
                    NativeMethods.EnablePrivilege("SeProfileSingleProcessPrivilege");

                    int trimmed = 0;
                    Process[] procs = Process.GetProcesses();
                    for (int p = 0; p < procs.Length; p++)
                    {
                        try
                        {
                            if (procs[p].Id <= 4) continue;
                            if (string.Equals(procs[p].ProcessName, "QuickCleaner", StringComparison.OrdinalIgnoreCase)) continue;
                            if (NativeMethods.EmptyWorkingSet(procs[p].Handle)) trimmed++;
                        }
                        catch { }
                        try { procs[p].Dispose(); } catch { }
                    }

                    int purgeStandbyCmd = 4; // MemoryPurgeStandbyList
                    int status = NativeMethods.NtSetSystemInformation(80, ref purgeStandbyCmd, sizeof(int));
                    logs.Add(string.Format("深度内存整理完成：已修剪 {0} 个进程工作集，Standby 缓存清理状态=0x{1:X}", trimmed, status));
                    break;
                }
            }

            return logs;
        }

        private static int KillPids(List<int> pids, HashSet<string> protectedSet)
        {
            int killed = 0;
            for (int i = 0; i < pids.Count; i++)
            {
                try
                {
                    using (Process p = Process.GetProcessById(pids[i]))
                    {
                        if (p.Id <= 4) continue;
                        if (protectedSet.Contains(p.ProcessName)) continue;
                        p.Kill();
                        killed++;
                    }
                }
                catch { }
            }
            return killed;
        }
    }

    public static class AppRunner
    {
        [STAThread]
        public static void Main(string[] args)
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string configPath = Path.Combine(baseDir, "config.json");
            Application app = new Application();
            MainWindow win = new MainWindow(configPath);
            app.Run(win);
        }

        public static string RunSelfTest(string configPath)
        {
            AppConfig cfg = MainWindow.LoadConfig(configPath);
            MainWindow win = new MainWindow(configPath);
            ScanResult scan = MainWindow.PerformSystemScan(cfg);
            win.Close();
            return string.Format("SELFTEST_OK|Rules={0}|Presets={1}|ProcGroups={2}|UptimeMin={3:N0}|AvailGB={4:N2}|AntigravityProcs={5}",
                cfg.PresetRules.Count, scan.Presets.Count, scan.ProcessGroups.Count,
                scan.Telemetry.Uptime.TotalMinutes, scan.Telemetry.AvailableRamGb, scan.Telemetry.AntigravityCount);
        }
    }
}
