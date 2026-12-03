// DefendNet Agent Setup: installs, updates and uninstalls the agent service.
//
// Compiled together with Agent.cs (it reuses ApiClient, Json and Quarantine)
// and with the agent exe, sysmonconfig.xml and an optional defaults.json
// (server_url, and api_key only for a -SharedKey build) embedded as resources
// by tools/agent/build_agent.ps1.
//
// A new laptop is enrolled with a one-time code IT creates on the website
// (Endpoints > Add laptop). Setup swaps the code for this laptop's own key.
// An update keeps the key already saved on the laptop, so needs no code.
//
//   DefendNetSetup.exe                         setup window
//   DefendNetSetup.exe /quiet [/server=URL] [/code=CODE] [/key=KEY] [/name=ID] [/sysmon]
//                                              unattended install (Intune etc.)
//   DefendNetSetup.exe /uninstall [/quiet]     remove the agent
//   DefendNetSetup.exe /check [/server=URL] [/key=KEY]
//                                              test the server and key only
// Exit codes: 0 ok, 1 failed, 2 bad arguments, 3 server or key rejected,
//             4 another setup is already running.
// Every run is logged to C:\ProgramData\DefendNet\Agent\logs\setup.log.
//
// C# 5 only (built with the .NET Framework compiler).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using DefendNet.Agent;
using Microsoft.Win32;

namespace DefendNet.Setup
{
    public class SetupOptions
    {
        public string ServerUrl = "";
        public string ApiKey = "";
        public string EnrollCode = "";
        public string EndpointId = "";
        public bool InstallSysmon;
        public bool LaunchTray;
    }

    public static class Installer
    {
        public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DefendNetAgent";
        const string LegacyTask = "DefendNetSysmonForwarder";

        public static string InstallDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "DefendNet", "Agent"); }
        }

        public static string DataDir { get { return AgentInfo.DefaultDataDir; } }
        public static string ConfigPath { get { return Path.Combine(DataDir, "agent.json"); } }

        public static bool IsInstalled
        {
            get
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(UninstallKey)) return key != null;
            }
        }

        public static bool SysmonInstalled
        {
            get
            {
                return ServiceController.GetServices().Any(s =>
                    s.ServiceName.Equals("Sysmon64", StringComparison.OrdinalIgnoreCase) ||
                    s.ServiceName.Equals("Sysmon", StringComparison.OrdinalIgnoreCase));
            }
        }

        /// <summary>Saved settings of an existing install (empty when there is none or it is unreadable).</summary>
        public static Dictionary<string, object> ExistingConfig()
        {
            try
            {
                if (File.Exists(ConfigPath)) return Json.ParseObject(File.ReadAllText(ConfigPath, Encoding.UTF8));
            }
            catch (Exception) { }
            return new Dictionary<string, object>();
        }

        public static string NormalizeUrl(string url)
        {
            url = (url ?? "").Trim().TrimEnd('/');
            if (url.EndsWith("/api/telemetry/ingest")) url = url.Substring(0, url.Length - "/api/telemetry/ingest".Length);
            if (url.EndsWith("/api")) url = url.Substring(0, url.Length - 4);
            return url;
        }

        /// <summary>The name this laptop reports as: /name=, else the saved one, else the computer name.</summary>
        public static string TargetEndpointId(SetupOptions o)
        {
            if (!string.IsNullOrWhiteSpace(o.EndpointId)) return o.EndpointId.Trim();
            return Json.Str(ExistingConfig(), "endpoint_id", AgentInfo.DefaultEndpointId());
        }

        /// <summary>Check the address is valid and the DefendNet server answers on it.</summary>
        static bool ReachServer(string serverUrl, Action<string> log)
        {
            Uri uri;
            if (!Uri.TryCreate(serverUrl, UriKind.Absolute, out uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
            {
                log("The server address must start with https:// (for example https://office-pc.your-tailnet.ts.net).");
                return false;
            }
            int status;
            try
            {
                new ApiClient(serverUrl, "").TrySend("GET", "/health", null, out status);
            }
            catch (Exception ex)
            {
                log("Cannot reach " + serverUrl + ": " + ex.Message);
                if (uri.Host.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase))
                    log("Check that Tailscale is installed on this laptop, signed in to the company account, and connected.");
                return false;
            }
            if (status != 200)
            {
                log(string.Format("{0} answered HTTP {1}; is this the DefendNet server?", serverUrl, status));
                return false;
            }
            return true;
        }

        /// <summary>Swap a one-time enrollment code for this laptop's own key (stored in o.ApiKey).</summary>
        static bool Enroll(SetupOptions o, string endpointId, Action<string> log)
        {
            if (!ReachServer(o.ServerUrl, log)) return false;
            log("Enrolling this laptop with the code from IT...");
            Dictionary<string, object> body = new Dictionary<string, object>();
            body["code"] = o.EnrollCode.Trim();
            body["endpoint_id"] = endpointId;
            body["hostname"] = Environment.MachineName;
            int status;
            string text;
            try
            {
                text = new ApiClient(o.ServerUrl, "").TrySend("POST", "/enroll", body, out status);
            }
            catch (Exception ex)
            {
                log("Enrollment failed: " + ex.Message);
                return false;
            }
            if (status == 200)
            {
                string key = "";
                try { key = Json.Str(Json.ParseObject(text), "api_key", ""); }
                catch (Exception) { }
                if (key.Length == 0)
                {
                    log("The server accepted the code but sent no key back. Ask IT for a new code.");
                    return false;
                }
                o.ApiKey = key;
                o.EnrollCode = ""; // used up: never send it again
                log("Enrolled. This laptop now has its own key.");
                return true;
            }
            if (status == 409)
                log("This laptop already has its own key. Leave the code empty to keep using it, or ask IT to revoke that key first.");
            else if (status == 429) log("Too many wrong codes were tried on the server. Wait 10 minutes, then try again.");
            else if (status == 404 || status == 405) log("The server is too old for enrollment codes. Ask IT to update DefendNet on the office PC.");
            else if (status == 401 || status == 422)
                log("The enrollment code was not accepted. It may be mistyped, already used, cancelled or expired. Ask IT for a new one.");
            else log(string.Format("Enrollment failed: the server answered HTTP {0}.", status));
            return false;
        }

        /// <summary>Check the server answers and accepts the key, without registering anything.</summary>
        public static bool CheckConnection(string serverUrl, string apiKey, string endpointId, Action<string> log)
        {
            if (!ReachServer(serverUrl, log)) return false;
            if (string.IsNullOrWhiteSpace(apiKey))
            {
                log("This laptop has no key yet. Enter the enrollment code from IT (Endpoints > Add laptop on the DefendNet website).");
                return false;
            }
            ApiClient api = new ApiClient(serverUrl, apiKey);
            int status;
            // Auth runs before the lookup: a good key gets 200, or 404 for a laptop not
            // registered yet; a wrong or revoked key 401, another laptop's key 403.
            try
            {
                api.TrySend("GET", "/endpoints/" + Uri.EscapeDataString(endpointId) + "/commands/pending", null, out status);
            }
            catch (Exception ex)
            {
                log("The key check failed: " + ex.Message);
                return false;
            }
            if (status == 401 || status == 403)
            {
                if (apiKey.StartsWith("dnk_"))
                    log("The server no longer accepts this laptop's key (IT may have revoked it). Ask IT for a new enrollment code.");
                else
                    log("The server rejected the telemetry key. Ask IT for an enrollment code instead.");
                return false;
            }
            if (status == 503)
            {
                log("The server has no telemetry key configured yet (HTTP 503).");
                return false;
            }
            log("Connected to " + serverUrl + " and the key was accepted.");
            return true;
        }

        public static bool Install(SetupOptions o, Action<string> log)
        {
            try
            {
                o.ServerUrl = NormalizeUrl(o.ServerUrl);
                o.ApiKey = (o.ApiKey ?? "").Trim();
                o.EnrollCode = (o.EnrollCode ?? "").Trim();
                string endpointId = TargetEndpointId(o);
                if (o.EnrollCode.Length > 0)
                {
                    if (!Enroll(o, endpointId, log)) return false;
                    // The code is used up now: save the key before anything else can fail.
                    WriteConfig(o, log);
                }
                if (!CheckConnection(o.ServerUrl, o.ApiKey, endpointId, log)) return false;

                StopService(log);
                // An update closes the app to replace it; bring it back afterwards even in
                // quiet mode, or the user loses the icon until they next sign in.
                if (StopTray()) o.LaunchTray = true;

                log("Copying files to " + InstallDir + " (Windows security checks new programs; this can take a minute)");
                Directory.CreateDirectory(InstallDir);
                WriteResource("DefendNetAgent.exe", Path.Combine(InstallDir, "DefendNetAgent.exe"), log);
                WriteResource("sysmonconfig.xml", Path.Combine(InstallDir, "sysmonconfig.xml"), log);
                WriteResource("DefendNetTray.exe", TrayPath, log);
                // The copy kept for uninstall must not carry the telemetry key:
                // Program Files is readable by every user. The build embeds a
                // keyless build of this setup for that; a keyless setup copies itself.
                string self = Assembly.GetExecutingAssembly().Location;
                string installedSetup = Path.Combine(InstallDir, "DefendNetSetup.exe");
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(installedSetup), StringComparison.OrdinalIgnoreCase))
                {
                    if (HasResource("DefendNetSetup.keyless.exe")) WriteResource("DefendNetSetup.keyless.exe", installedSetup, log);
                    else if (!HasResource("defaults.json")) File.Copy(self, installedSetup, true);
                    else throw new InvalidOperationException("This setup has no keyless uninstaller; rebuild it with build_agent.ps1.");
                }

                WriteConfig(o, log);
                DisableLegacyForwarder(log);

                if (o.InstallSysmon && !SysmonInstalled) InstallSysmon(log);

                RegisterService(log);
                RegisterUninstall();
                log("Starting the DefendNet Agent service...");
                using (ServiceController sc = new ServiceController(AgentInfo.ServiceName))
                {
                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                }
                bool ok = WaitForFirstHeartbeat(o, log);
                RegisterTray(o.LaunchTray, log);
                return ok;
            }
            catch (Exception ex)
            {
                log("Setup failed: " + ex.Message);
                return false;
            }
        }

        const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const string RunValue = "DefendNetTray";

        static string TrayPath { get { return Path.Combine(InstallDir, "DefendNetTray.exe"); } }

        /// <summary>Start the tray app at every sign-in, for every user, and now for this user.</summary>
        static void RegisterTray(bool launchNow, Action<string> log)
        {
            using (RegistryKey key = Registry.LocalMachine.CreateSubKey(RunKey))
                key.SetValue(RunValue, "\"" + TrayPath + "\"");
            if (!launchNow) return;
            // Setup runs elevated; Explorer starts the tray as the normal signed-in user.
            try { Process.Start("explorer.exe", "\"" + TrayPath + "\""); }
            catch (Exception) { }
            log("The DefendNet icon is in the taskbar notification area (next to the clock).");
        }

        /// <summary>Closes every running copy of the app; true if one was running.</summary>
        static bool StopTray()
        {
            bool wasRunning = false;
            foreach (Process p in Process.GetProcessesByName("DefendNetTray"))
            {
                using (p)
                {
                    wasRunning = true;
                    try
                    {
                        p.Kill();
                        p.WaitForExit(5000);
                    }
                    catch (Exception) { }
                }
            }
            return wasRunning;
        }

        static bool HasResource(string name)
        {
            return Assembly.GetExecutingAssembly().GetManifestResourceNames().Contains(name);
        }

        static void WriteResource(string name, string path, Action<string> log)
        {
            Stopwatch timer = Stopwatch.StartNew();
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) throw new InvalidOperationException("Setup is missing its embedded " + name + "; rebuild it with build_agent.ps1.");
                using (FileStream f = File.Create(path)) s.CopyTo(f);
            }
            // Only worth a line when Windows held the file up (antivirus scan of a new program).
            if (timer.Elapsed.TotalSeconds >= 5)
                log(string.Format("  {0} took {1:0} s (checked by Windows security)", Path.GetFileName(path), timer.Elapsed.TotalSeconds));
        }

        /// <summary>Every run, window or quiet, appends to logs\setup.log so a stuck or failed
        /// install can be diagnosed afterwards. Each line is flushed immediately.</summary>
        public static Action<string> WithFileLog(Action<string> inner)
        {
            string file = Path.Combine(DataDir, "logs", "setup.log");
            return delegate(string line)
            {
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(file));
                    File.AppendAllText(file, string.Format("{0:s} {1}{2}", DateTime.Now, line, Environment.NewLine), new UTF8Encoding(false));
                }
                catch (Exception) { }
                if (inner != null) inner(line);
            };
        }

        /// <summary>The config holds the telemetry key: only SYSTEM and Administrators may read it.</summary>
        static void WriteConfig(SetupOptions o, Action<string> log)
        {
            Directory.CreateDirectory(DataDir);
            DirectorySecurity acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            foreach (WellKnownSidType sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            {
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            }
            Directory.SetAccessControl(DataDir, acl);

            Dictionary<string, object> config = ExistingConfig();
            config["server_url"] = o.ServerUrl;
            config["api_key"] = o.ApiKey;
            if (!string.IsNullOrWhiteSpace(o.EndpointId)) config["endpoint_id"] = o.EndpointId.Trim();
            else if (!config.ContainsKey("endpoint_id")) config["endpoint_id"] = AgentInfo.DefaultEndpointId();
            File.WriteAllText(ConfigPath, Json.Serialize(config), new UTF8Encoding(false));
            log("Saved settings (readable by administrators only). This laptop reports as " + config["endpoint_id"] + ".");
        }

        static int Run(string file, string args)
        {
            ProcessStartInfo psi = new ProcessStartInfo(file, args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process p = Process.Start(psi))
            {
                p.StandardError.ReadToEndAsync();
                p.StandardOutput.ReadToEnd();
                p.WaitForExit(120000);
                return p.HasExited ? p.ExitCode : -1;
            }
        }

        static void DisableLegacyForwarder(Action<string> log)
        {
            if (Run("schtasks.exe", "/Query /TN " + LegacyTask) != 0) return;
            Run("schtasks.exe", "/End /TN " + LegacyTask);
            Run("schtasks.exe", "/Change /TN " + LegacyTask + " /DISABLE");
            log("Turned off the old Python forwarder task so this laptop does not report twice.");
        }

        static void InstallSysmon(Action<string> log)
        {
            log("Downloading Microsoft Sysmon...");
            string temp = Path.Combine(Path.GetTempPath(), "DefendNetSysmon_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(temp);
            try
            {
                string zip = Path.Combine(temp, "Sysmon.zip");
                using (WebClient web = new WebClient()) web.DownloadFile("https://download.sysinternals.com/files/Sysmon.zip", zip);
                ZipFile.ExtractToDirectory(zip, temp);
                string exe = Path.Combine(temp, Environment.Is64BitOperatingSystem ? "Sysmon64.exe" : "Sysmon.exe");
                log("Installing Sysmon with the DefendNet configuration...");
                int code = Run(exe, "-accepteula -i \"" + Path.Combine(InstallDir, "sysmonconfig.xml") + "\"");
                log(code == 0 ? "Sysmon installed." : "Sysmon setup returned code " + code + "; the agent still sends heartbeats and Defender alerts.");
            }
            catch (Exception ex)
            {
                log("Sysmon could not be installed (" + ex.Message + "). The agent still sends heartbeats and Defender alerts.");
            }
            finally
            {
                try { Directory.Delete(temp, true); } catch (Exception) { }
            }
        }

        static bool ServiceExists()
        {
            return ServiceController.GetServices().Any(s => s.ServiceName == AgentInfo.ServiceName);
        }

        static void StopService(Action<string> log)
        {
            if (!ServiceExists()) return;
            using (ServiceController sc = new ServiceController(AgentInfo.ServiceName))
            {
                if (sc.Status == ServiceControllerStatus.Stopped) return;
                log("Stopping the running agent...");
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
            }
        }

        static void RegisterService(Action<string> log)
        {
            string bin = "\"" + Path.Combine(InstallDir, "DefendNetAgent.exe") + "\"";
            string quotedBin = "\"" + bin.Replace("\"", "\\\"") + "\"";
            int code = ServiceExists()
                ? Run("sc.exe", "config " + AgentInfo.ServiceName + " binPath= " + quotedBin + " start= delayed-auto")
                : Run("sc.exe", "create " + AgentInfo.ServiceName + " binPath= " + quotedBin + " start= delayed-auto DisplayName= \"DefendNet Agent\"");
            if (code != 0) throw new InvalidOperationException("Could not register the Windows service (sc.exe code " + code + ").");
            Run("sc.exe", "description " + AgentInfo.ServiceName + " \"Reports this laptop to the DefendNet server and applies containment commands from the security team.\"");
            Run("sc.exe", "failure " + AgentInfo.ServiceName + " reset= 86400 actions= restart/60000/restart/60000/restart/60000");
            log("Registered the DefendNet Agent service (starts with Windows, restarts if it stops).");
        }

        static void RegisterUninstall()
        {
            string setup = Path.Combine(InstallDir, "DefendNetSetup.exe");
            using (RegistryKey key = Registry.LocalMachine.CreateSubKey(UninstallKey))
            {
                key.SetValue("DisplayName", "DefendNet Agent");
                key.SetValue("DisplayVersion", AgentInfo.Version);
                key.SetValue("Publisher", "DefendNet");
                key.SetValue("InstallLocation", InstallDir);
                key.SetValue("DisplayIcon", Path.Combine(InstallDir, "DefendNetAgent.exe"));
                key.SetValue("UninstallString", "\"" + setup + "\" /uninstall");
                key.SetValue("QuietUninstallString", "\"" + setup + "\" /uninstall /quiet");
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                key.SetValue("EstimatedSize", 300, RegistryValueKind.DWord);
            }
        }

        static bool WaitForFirstHeartbeat(SetupOptions o, Action<string> log)
        {
            string id = Json.Str(ExistingConfig(), "endpoint_id", AgentInfo.DefaultEndpointId());
            ApiClient api = new ApiClient(o.ServerUrl, o.ApiKey);
            for (int i = 0; i < 12; i++)
            {
                Thread.Sleep(2500);
                try
                {
                    int status;
                    string body = api.TrySend("GET", "/endpoints", null, out status);
                    object list;
                    if (status == 200 && Json.ParseObject(body).TryGetValue("endpoints", out list) && list is System.Collections.IEnumerable)
                    {
                        foreach (object item in (System.Collections.IEnumerable)list)
                        {
                            Dictionary<string, object> e = item as Dictionary<string, object>;
                            if (e != null && Json.Str(e, "endpoint_id", "") == id &&
                                Json.Str(e, "agent_version", "").StartsWith("windows-agent-"))
                            {
                                log("Done. This laptop is now visible on the DefendNet dashboard as " + id + ".");
                                return true;
                            }
                        }
                    }
                }
                catch (Exception) { }
            }
            log("The service is running but the server has not shown " + id + " yet. Check " +
                Path.Combine(DataDir, "logs", "agent.log") + " (administrators only).");
            return true;
        }

        public static bool Uninstall(Action<string> log)
        {
            try
            {
                StopService(log);
                log("Removing any DefendNet quarantine firewall rules...");
                string error = Quarantine.RunFirewall(Quarantine.RestoreScript, 0);
                if (error != null) log("Warning: firewall rules could not be removed: " + error);
                if (ServiceExists()) Run("sc.exe", "delete " + AgentInfo.ServiceName);
                Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false);
                using (RegistryKey run = Registry.LocalMachine.OpenSubKey(RunKey, true))
                    if (run != null) run.DeleteValue(RunValue, false);
                StopTray();
                if (Directory.Exists(DataDir)) Directory.Delete(DataDir, true);
                log("Removed the service, settings and key.");

                string self = Path.GetFullPath(Assembly.GetExecutingAssembly().Location);
                if (self.StartsWith(Path.GetFullPath(InstallDir), StringComparison.OrdinalIgnoreCase))
                {
                    // Cannot delete our own folder while running: a helper waits for
                    // this process to exit (after the last message box), then removes it.
                    string cleanup = string.Format(
                        "Wait-Process -Id {0} -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; Remove-Item -LiteralPath '{1}' -Recurse -Force",
                        Process.GetCurrentProcess().Id, InstallDir.Replace("'", "''"));
                    ProcessStartInfo psi = new ProcessStartInfo("powershell.exe",
                        "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " +
                        Convert.ToBase64String(Encoding.Unicode.GetBytes(cleanup)));
                    psi.CreateNoWindow = true;
                    psi.UseShellExecute = false;
                    Process.Start(psi);
                }
                else if (Directory.Exists(InstallDir))
                {
                    Directory.Delete(InstallDir, true);
                }
                log("DefendNet Agent was uninstalled. Sysmon, if installed, was left in place.");
                return true;
            }
            catch (Exception ex)
            {
                log("Uninstall failed: " + ex.Message);
                return false;
            }
        }
    }

    public class SetupForm : Form
    {
        readonly TextBox server = new TextBox();
        readonly TextBox code = new TextBox();
        readonly CheckBox sysmon = new CheckBox();
        readonly SetupOptions defaults;
        readonly TextBox output = new TextBox();
        readonly Button install = new Button();
        readonly Button uninstall = new Button();
        readonly Button close = new Button();

        public SetupForm(SetupOptions defaults)
        {
            Text = "DefendNet Agent Setup";
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(560, 470);
            BackColor = Color.White;

            Label title = new Label();
            title.Text = Installer.IsInstalled ? "Update the DefendNet Agent" : "Install the DefendNet Agent";
            title.Font = new Font(Font.FontFamily, 14f, FontStyle.Bold);
            title.SetBounds(20, 16, 520, 30);

            Label intro = new Label();
            intro.Text = "The agent runs in the background as a Windows service. It reports this laptop to your company's " +
                         "DefendNet server and lets the security team contain it if it is attacked. It works on any network.";
            intro.SetBounds(20, 50, 520, 48);

            Label serverLabel = new Label();
            serverLabel.Text = "Server address";
            serverLabel.SetBounds(20, 108, 520, 18);
            server.SetBounds(20, 128, 520, 24);
            server.Text = defaults.ServerUrl;

            this.defaults = defaults;
            Label keyLabel = new Label();
            keyLabel.Text = defaults.ApiKey.Length > 0
                ? "Enrollment code from IT (optional: this laptop already has a key)"
                : "Enrollment code from IT (for example ABCD-EFGH-JKMN)";
            keyLabel.SetBounds(20, 162, 520, 18);
            code.SetBounds(20, 182, 260, 24);
            code.CharacterCasing = CharacterCasing.Upper;
            code.Text = defaults.EnrollCode;

            bool hasSysmon = Installer.SysmonInstalled;
            sysmon.Text = hasSysmon
                ? "Microsoft Sysmon is already installed (used for live detection)"
                : "Install Microsoft Sysmon for live detection (downloads from Microsoft)";
            sysmon.Checked = !hasSysmon;
            sysmon.Enabled = !hasSysmon;
            sysmon.SetBounds(20, 218, 520, 22);

            Label nameLabel = new Label();
            string existingId = Json.Str(Installer.ExistingConfig(), "endpoint_id", AgentInfo.DefaultEndpointId());
            nameLabel.Text = "This laptop will appear on the dashboard as: " + existingId;
            nameLabel.ForeColor = Color.DimGray;
            nameLabel.SetBounds(20, 246, 520, 18);

            output.Multiline = true;
            output.ReadOnly = true;
            output.ScrollBars = ScrollBars.Vertical;
            output.BackColor = Color.FromArgb(248, 248, 248);
            output.SetBounds(20, 274, 520, 140);

            install.Text = Installer.IsInstalled ? "Update" : "Install";
            install.SetBounds(360, 426, 85, 30);
            install.Click += delegate { RunJob(true); };
            close.Text = "Close";
            close.SetBounds(455, 426, 85, 30);
            close.Click += delegate { Close(); };
            uninstall.Text = "Uninstall";
            uninstall.SetBounds(20, 426, 85, 30);
            uninstall.Visible = Installer.IsInstalled;
            uninstall.Click += delegate
            {
                if (MessageBox.Show(this, "Remove the DefendNet Agent from this laptop? Any quarantine rules are removed too.",
                        Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes) RunJob(false);
            };
            AcceptButton = install;

            Controls.AddRange(new Control[] { title, intro, serverLabel, server, keyLabel, code, sysmon, nameLabel, output, install, close, uninstall });
        }

        void Log(string line)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(Log), line);
                return;
            }
            output.AppendText(line + Environment.NewLine);
        }

        void RunJob(bool isInstall)
        {
            SetupOptions o = new SetupOptions();
            o.ServerUrl = server.Text;
            // A run that already enrolled saved this laptop's own key: use it rather than
            // the key known when the window opened, so a retry does not need a new code.
            string savedKey = Json.Str(Installer.ExistingConfig(), "api_key", "");
            o.ApiKey = savedKey.StartsWith("dnk_") ? savedKey : defaults.ApiKey;
            o.EnrollCode = code.Text;
            o.EndpointId = defaults.EndpointId;
            o.InstallSysmon = sysmon.Enabled && sysmon.Checked;
            o.LaunchTray = true;
            install.Enabled = uninstall.Enabled = close.Enabled = false;
            output.Clear();
            Thread worker = new Thread(delegate()
            {
                Action<string> log = Installer.WithFileLog(Log);
                log(isInstall ? "Install (setup window)" : "Uninstall (setup window)");
                bool ok = isInstall ? Installer.Install(o, log) : Installer.Uninstall(log);
                BeginInvoke(new Action(delegate
                {
                    close.Enabled = true;
                    if (o.EnrollCode.Length == 0) code.Text = ""; // the code was used, even if a later step failed
                    install.Enabled = isInstall || !ok;
                    uninstall.Visible = Installer.IsInstalled;
                    uninstall.Enabled = true;
                    if (ok && isInstall) install.Text = "Update";
                    if (ok && !isInstall) install.Text = "Install";
                }));
            });
            worker.IsBackground = true;
            worker.Start();
        }
    }

    public static class Program
    {
        [DllImport("kernel32.dll")]
        static extern bool AttachConsole(int processId);

        static bool IsAdministrator()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        static SetupOptions EmbeddedDefaults()
        {
            SetupOptions o = new SetupOptions();
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("defaults.json"))
            {
                if (s == null) return o;
                using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                {
                    Dictionary<string, object> d = Json.ParseObject(r.ReadToEnd());
                    o.ServerUrl = Json.Str(d, "server_url", "");
                    o.ApiKey = Json.Str(d, "api_key", "");
                }
            }
            // An existing install keeps its address and key unless new ones are given.
            Dictionary<string, object> existing = Installer.ExistingConfig();
            if (o.ServerUrl.Length == 0) o.ServerUrl = Json.Str(existing, "server_url", "");
            string savedKey = Json.Str(existing, "api_key", "");
            // A laptop's own key always beats a shared key built into this setup: the
            // server refuses the shared key for a laptop that has been enrolled.
            if (o.ApiKey.Length == 0 || savedKey.StartsWith("dnk_")) o.ApiKey = savedKey;
            return o;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // TLS 1.2
            bool quiet = false, doUninstall = false, check = false;
            SetupOptions o = EmbeddedDefaults();
            foreach (string raw in args)
            {
                string a = raw.TrimStart('/', '-');
                string lower = a.ToLowerInvariant();
                if (lower == "quiet" || lower == "silent" || lower == "s") quiet = true;
                else if (lower == "uninstall") doUninstall = true;
                else if (lower == "check") check = true;
                else if (lower == "sysmon") o.InstallSysmon = true;
                else if (lower.StartsWith("server=")) o.ServerUrl = a.Substring(7);
                else if (lower.StartsWith("key=")) o.ApiKey = a.Substring(4);
                else if (lower.StartsWith("code=")) o.EnrollCode = a.Substring(5);
                else if (lower.StartsWith("name=")) o.EndpointId = a.Substring(5);
                else
                {
                    AttachConsole(-1);
                    Console.Error.WriteLine("Unknown option " + raw);
                    return 2;
                }
            }

            if (check)
            {
                AttachConsole(-1);
                Console.WriteLine();
                return Installer.CheckConnection(Installer.NormalizeUrl(o.ServerUrl), o.ApiKey, Installer.TargetEndpointId(o), Console.WriteLine) ? 0 : 3;
            }

            if (!IsAdministrator())
            {
                // Ask Windows for administrator rights, then run again with the same options.
                ProcessStartInfo psi = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,
                    string.Join(" ", args.Select(x => "\"" + x.Replace("\"", "") + "\"")));
                psi.Verb = "runas";
                psi.UseShellExecute = true;
                try
                {
                    using (Process p = Process.Start(psi))
                    {
                        p.WaitForExit();
                        return p.ExitCode;
                    }
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    if (!quiet) MessageBox.Show("DefendNet Agent Setup needs administrator rights.", "DefendNet Agent Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 1;
                }
            }

            // Two setups at once fight over the service and files (one stopping it while the
            // other copies), which can leave a half-updated install. Allow only one.
            using (Mutex single = new Mutex(false, @"Global\DefendNetAgentSetup"))
            {
                bool owned;
                try { owned = single.WaitOne(0); }
                catch (AbandonedMutexException) { owned = true; }
                if (!owned)
                {
                    if (!quiet) MessageBox.Show("DefendNet Agent Setup is already open. Finish or close that window first.",
                        "DefendNet Agent Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 4;
                }
                try { return RunOwned(o, quiet, doUninstall); }
                finally { single.ReleaseMutex(); }
            }
        }

        static int RunOwned(SetupOptions o, bool quiet, bool doUninstall)
        {
            if (quiet)
            {
                // Same lines in %TEMP%\DefendNetSetup.log (for whoever ran it) and the agent's logs\setup.log.
                string tempLog = Path.Combine(Path.GetTempPath(), "DefendNetSetup.log");
                Action<string> log = Installer.WithFileLog(delegate(string line)
                {
                    try { File.AppendAllText(tempLog, string.Format("{0:s} {1}{2}", DateTime.Now, line, Environment.NewLine), new UTF8Encoding(false)); }
                    catch (Exception) { }
                });
                log(doUninstall ? "Uninstall, quiet" : "Install, quiet");
                if (doUninstall) return Installer.Uninstall(log) ? 0 : 1;
                return Installer.Install(o, log) ? 0 : 1;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (doUninstall)
            {
                if (MessageBox.Show("Remove the DefendNet Agent from this laptop? Any quarantine rules are removed too.",
                        "DefendNet Agent Setup", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return 0;
                StringBuilder lines = new StringBuilder();
                bool ok = Installer.Uninstall(Installer.WithFileLog(line => lines.AppendLine(line)));
                MessageBox.Show(lines.ToString(), "DefendNet Agent Setup", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
                return ok ? 0 : 1;
            }
            Application.Run(new SetupForm(o));
            return 0;
        }
    }
}
