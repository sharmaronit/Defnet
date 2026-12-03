// DefendNet Agent: a native Windows service for company laptops.
//
// Replaces the Python Sysmon forwarder with one self-contained exe that needs
// nothing installed (it runs on the .NET Framework 4 that ships with Windows).
// Every few seconds it:
//   1. sends a heartbeat to the DefendNet server,
//   2. fetches and applies quarantine / restore commands (Windows Firewall),
//   3. forwards new Sysmon events (process, network, file, registry),
//   4. forwards new Microsoft Defender detections.
// Events are read by Windows event log record ID and the ID only advances
// after the server accepts a batch, so events are caught up after a network
// outage instead of being lost.
//
// The API contract matches tools/sysmon/forwarder.py.
//
// Usage:
//   DefendNetAgent.exe                          run as the Windows service
//   DefendNetAgent.exe --console [--once]       run in this window (testing)
//   DefendNetAgent.exe --print-quarantine [ports]  show the firewall rules a
//                                               quarantine would create
//   --config <path>  use another agent.json (state and logs go next to it)
//
// Compiled with the C# 5 compiler in the .NET Framework: keep to C# 5 syntax.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Reflection;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Xml;

#if SETUP
[assembly: AssemblyTitle("DefendNet Agent Setup")]
[assembly: AssemblyDescription("Installs the DefendNet Agent service.")]
#elif TRAY
[assembly: AssemblyTitle("DefendNet")]
[assembly: AssemblyDescription("Shows this laptop's DefendNet protection status.")]
#else
[assembly: AssemblyTitle("DefendNet Agent")]
[assembly: AssemblyDescription("Reports this laptop to the DefendNet server and applies containment commands.")]
#endif
[assembly: AssemblyCompany("DefendNet")]
[assembly: AssemblyProduct("DefendNet")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace DefendNet.Agent
{
    public static class AgentInfo
    {
        public const string Version = "1.0.0";
        public const string ServiceName = "DefendNetAgent";
        public const string FirewallGroup = "DefendNet Endpoint Quarantine";
        public const string SysmonLog = "Microsoft-Windows-Sysmon/Operational";
        public const string DefenderLog = "Microsoft-Windows-Windows Defender/Operational";
        public static readonly int[] SysmonEventIds = { 1, 3, 11, 13 };
        public static readonly int[] DefenderEventIds = { 1116, 1117 };

        public static string DefaultDataDir
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "DefendNet", "Agent");
            }
        }

        public static string SysmonEventType(int id)
        {
            switch (id)
            {
                case 1: return "process_creation";
                case 3: return "network_connect";
                case 11: return "file_create";
                case 13: return "registry_set";
                default: return "sysmon_event";
            }
        }

        /// <summary>Lowercase computer name with only [a-z0-9_.-], as the heartbeat agents use.</summary>
        /// <summary>"Windows 11 Home Single Language 24H2 (build 26100)". Environment.OSVersion
        /// reports 6.2 to programs without a Windows 10 manifest, so read the registry.</summary>
        public static string WindowsName()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    string product = Convert.ToString(k.GetValue("ProductName", "Windows"));
                    string build = Convert.ToString(k.GetValue("CurrentBuild", ""));
                    string release = Convert.ToString(k.GetValue("DisplayVersion", k.GetValue("ReleaseId", "")));
                    int n;
                    // Windows 11 still says "Windows 10" in ProductName.
                    if (int.TryParse(build, out n) && n >= 22000) product = product.Replace("Windows 10", "Windows 11");
                    return (product + " " + release).Trim() + (build.Length > 0 ? " (build " + build + ")" : "");
                }
            }
            catch (Exception) { return "Windows " + Environment.OSVersion.Version; }
        }

        public static string DefaultEndpointId()
        {
            string id = Regex.Replace(Environment.MachineName.ToLowerInvariant(), "[^a-z0-9_.-]", "-").Trim('-');
            return id.Length > 0 ? id : "windows-laptop";
        }
    }

    public static class Json
    {
        public static JavaScriptSerializer Create()
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            js.MaxJsonLength = int.MaxValue;
            return js;
        }

        public static string Serialize(object value) { return Create().Serialize(value); }

        public static Dictionary<string, object> ParseObject(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return new Dictionary<string, object>();
            Dictionary<string, object> result = Create().Deserialize<Dictionary<string, object>>(text);
            return result ?? new Dictionary<string, object>();
        }

        public static string Str(IDictionary<string, object> d, string key, string fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                string s = Convert.ToString(v).Trim();
                if (s.Length > 0) return s;
            }
            return fallback;
        }

        public static long Long(IDictionary<string, object> d, string key, long fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                try { return Convert.ToInt64(v); } catch (Exception) { }
            }
            return fallback;
        }

        public static bool Bool(IDictionary<string, object> d, string key, bool fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v is bool) return (bool)v;
            return fallback;
        }

        public static List<int> Ports(object value)
        {
            List<int> ports = new List<int>();
            IEnumerable items = value as IEnumerable;
            if (items == null || value is string) return ports;
            foreach (object item in items)
            {
                int port;
                try { port = Convert.ToInt32(item); } catch (Exception) { continue; }
                if (port >= 1 && port <= 65535 && !ports.Contains(port)) ports.Add(port);
            }
            ports.Sort();
            return ports;
        }
    }

    public static class Log
    {
        static readonly object Gate = new object();
        static string logPath;
        public static bool ToConsole;

        public static void Init(string dataDir)
        {
            string dir = Path.Combine(dataDir, "logs");
            Directory.CreateDirectory(dir);
            logPath = Path.Combine(dir, "agent.log");
        }

        public static void Info(string message) { Write("INFO", message); }
        public static void Warn(string message) { Write("WARN", message); }

        /// <summary>Record a crash before Windows ends the process, so "terminated
        /// unexpectedly" in the event log always has an explanation in agent.log.</summary>
        public static void CatchCrashes()
        {
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
            {
                Write("CRASH", "Unhandled error, the service will restart: " + e.ExceptionObject);
            };
        }

        static void Write(string level, string message)
        {
            string line = string.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}", DateTime.Now, level, message);
            lock (Gate)
            {
                if (ToConsole) Console.WriteLine(line);
                if (logPath == null) return;
                try
                {
                    FileInfo info = new FileInfo(logPath);
                    if (info.Exists && info.Length > 1024 * 1024)
                    {
                        string old = logPath + ".1";
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(logPath, old);
                    }
                    File.AppendAllText(logPath, line + Environment.NewLine, Encoding.UTF8);
                }
                catch (Exception) { }
            }
        }
    }

    public class AgentConfig
    {
        public string ServerUrl;
        public string ApiKey;
        public string EndpointId;
        public string Topology = "enterprise_20n";
        public string Source = "sysmon_forwarder";
        public string TargetNode = "node_05_app";
        public int PollSeconds = 5;
        public int BatchSize = 25;
        public List<int> ProtectedPorts = new List<int> { 22, 80, 443, 445, 3389, 5432 };
        public Dictionary<string, string> IpNodeMap = new Dictionary<string, string>();

        public static AgentConfig Load(string path)
        {
            Dictionary<string, object> d = Json.ParseObject(File.ReadAllText(path, Encoding.UTF8));
            AgentConfig c = new AgentConfig();
            c.ServerUrl = Json.Str(d, "server_url", "").TrimEnd('/');
            c.ApiKey = Json.Str(d, "api_key", "");
            c.EndpointId = Json.Str(d, "endpoint_id", AgentInfo.DefaultEndpointId());
            c.Topology = Json.Str(d, "topology", c.Topology);
            c.Source = Json.Str(d, "source", c.Source);
            c.TargetNode = Json.Str(d, "target_node", c.TargetNode);
            c.PollSeconds = (int)Math.Max(2, Math.Min(300, Json.Long(d, "poll_seconds", c.PollSeconds)));
            c.BatchSize = (int)Math.Max(1, Math.Min(200, Json.Long(d, "batch_size", c.BatchSize)));
            object ports;
            if (d.TryGetValue("protected_ports", out ports))
            {
                List<int> parsed = Json.Ports(ports);
                if (parsed.Count > 0) c.ProtectedPorts = parsed;
            }
            object map;
            if (d.TryGetValue("ip_node_map", out map) && map is IDictionary<string, object>)
            {
                foreach (KeyValuePair<string, object> kv in (IDictionary<string, object>)map)
                {
                    if (kv.Value != null) c.IpNodeMap[kv.Key] = Convert.ToString(kv.Value);
                }
            }
            if (!Regex.IsMatch(c.EndpointId, "^[A-Za-z0-9_.-]+$"))
                throw new InvalidDataException("endpoint_id may contain only letters, numbers, dot, dash and underscore");
            if (!(c.ServerUrl.StartsWith("https://") || c.ServerUrl.StartsWith("http://")))
                throw new InvalidDataException("server_url must start with https:// or http://");
            return c;
        }
    }

    public class ApiException : Exception
    {
        public int Status;
        public ApiException(int status, string message) : base(message) { Status = status; }
    }

    public class ApiClient
    {
        readonly string root;
        readonly string apiKey;

        public ApiClient(string serverUrl, string key)
        {
            root = serverUrl.TrimEnd('/') + "/api";
            apiKey = key;
        }

        /// <summary>System proxies cannot reach tailnet or LAN addresses, and auto-detecting them costs seconds.</summary>
        static bool BypassProxy(Uri uri)
        {
            if (uri.IsLoopback || uri.Host.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase)) return true;
            IPAddress ip;
            return IPAddress.TryParse(uri.Host, out ip) && Network.IsPrivate(ip);
        }

        /// <summary>Send a request; returns the body, throws ApiException for a non-2xx status.</summary>
        public string Send(string method, string path, object body)
        {
            int status;
            string text = TrySend(method, path, body, out status);
            if (status < 200 || status >= 300)
            {
                string detail = text ?? "";
                if (detail.Length > 300) detail = detail.Substring(0, 300);
                throw new ApiException(status, string.Format("{0} {1} returned HTTP {2} {3}", method, path, status, detail));
            }
            return text;
        }

        public string TrySend(string method, string path, object body, out int status)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(root + path);
            req.Method = method;
            req.Timeout = 20000;
            req.ReadWriteTimeout = 20000;
            req.UserAgent = "DefendNetAgent/" + AgentInfo.Version;
            req.Accept = "application/json";
            if (BypassProxy(req.RequestUri)) req.Proxy = null;
            if (!string.IsNullOrEmpty(apiKey)) req.Headers["Authorization"] = "Bearer " + apiKey;
            if (body != null)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(Json.Serialize(body));
                req.ContentType = "application/json";
                req.ContentLength = bytes.Length;
                using (Stream s = req.GetRequestStream()) s.Write(bytes, 0, bytes.Length);
            }
            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    status = (int)resp.StatusCode;
                    return ReadBody(resp);
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse resp = ex.Response as HttpWebResponse;
                if (resp == null) throw;
                using (resp)
                {
                    status = (int)resp.StatusCode;
                    return ReadBody(resp);
                }
            }
        }

        static string ReadBody(HttpWebResponse resp)
        {
            using (StreamReader reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) return reader.ReadToEnd();
        }
    }

    public static class Network
    {
        public static bool IsPrivate(IPAddress ip)
        {
            foreach (string cidr in Quarantine.ContainedRanges)
            {
                BigInteger lo, hi;
                bool v6;
                Quarantine.ParseCidr(cidr, out lo, out hi, out v6);
                if (v6 != (ip.AddressFamily == AddressFamily.InterNetworkV6)) continue;
                BigInteger v = Quarantine.ToNumber(ip);
                if (v >= lo && v <= hi) return true;
            }
            return false;
        }

        /// <summary>Primary physical IPv4 and the Tailscale IPv4 (100.64.0.0/10), if any.</summary>
        public static void LocalAddresses(out string primary, out string tailnet)
        {
            primary = "";
            tailnet = "";
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation addr in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (addr.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        byte[] b = addr.Address.GetAddressBytes();
                        if (b[0] == 169 && b[1] == 254) continue;
                        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                        {
                            if (tailnet.Length == 0) tailnet = addr.Address.ToString();
                        }
                        else if (primary.Length == 0)
                        {
                            primary = addr.Address.ToString();
                        }
                    }
                }
            }
            catch (Exception) { }
        }
    }

    /// <summary>
    /// Quarantine = Windows Firewall rules in one group. Outbound TCP to the
    /// protected ports is blocked only towards private and tailnet ranges
    /// (lateral movement), minus the DefendNet server's own addresses, so the
    /// agent can still receive the restore command and Tailscale's relays
    /// (public, TCP 443) keep working. Block rules beat allow rules in Windows
    /// Firewall, which is why the server is carved out of the ranges rather
    /// than allowed by a separate rule.
    /// </summary>
    public static class Quarantine
    {
        public static readonly string[] ContainedRanges =
        {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
            "fc00::/7", "fe80::/10",
        };

        public static BigInteger ToNumber(IPAddress ip)
        {
            byte[] be = ip.GetAddressBytes();
            byte[] le = new byte[be.Length + 1];
            for (int i = 0; i < be.Length; i++) le[i] = be[be.Length - 1 - i];
            return new BigInteger(le);
        }

        static IPAddress FromNumber(BigInteger value, bool v6)
        {
            int size = v6 ? 16 : 4;
            byte[] le = value.ToByteArray();
            byte[] be = new byte[size];
            for (int i = 0; i < size && i < le.Length; i++) be[size - 1 - i] = le[i];
            return new IPAddress(be);
        }

        public static void ParseCidr(string cidr, out BigInteger lo, out BigInteger hi, out bool v6)
        {
            string[] parts = cidr.Split('/');
            IPAddress ip = IPAddress.Parse(parts[0]);
            v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
            int bits = v6 ? 128 : 32;
            int prefix = int.Parse(parts[1]);
            BigInteger size = BigInteger.Pow(2, bits - prefix);
            lo = ToNumber(ip) / size * size;
            hi = lo + size - 1;
        }

        /// <summary>The address ranges the outbound block covers, with the server's addresses cut out.</summary>
        public static List<string> BlockedRemoteRanges(IList<IPAddress> keepOpen)
        {
            List<string> result = new List<string>();
            foreach (string cidr in ContainedRanges)
            {
                BigInteger lo, hi;
                bool v6;
                ParseCidr(cidr, out lo, out hi, out v6);
                List<BigInteger[]> pieces = new List<BigInteger[]> { new BigInteger[] { lo, hi } };
                foreach (IPAddress ip in keepOpen)
                {
                    if ((ip.AddressFamily == AddressFamily.InterNetworkV6) != v6) continue;
                    BigInteger x = ToNumber(ip);
                    List<BigInteger[]> next = new List<BigInteger[]>();
                    foreach (BigInteger[] p in pieces)
                    {
                        if (x < p[0] || x > p[1]) { next.Add(p); continue; }
                        if (x > p[0]) next.Add(new BigInteger[] { p[0], x - 1 });
                        if (x < p[1]) next.Add(new BigInteger[] { x + 1, p[1] });
                    }
                    pieces = next;
                }
                foreach (BigInteger[] p in pieces)
                {
                    string a = FromNumber(p[0], v6).ToString();
                    result.Add(p[0] == p[1] ? a : a + "-" + FromNumber(p[1], v6).ToString());
                }
            }
            return result;
        }

        /// <summary>Addresses of the DefendNet server, or null when the name cannot be resolved.</summary>
        public static List<IPAddress> ServerAddresses(string serverUrl)
        {
            try
            {
                string host = new Uri(serverUrl).Host.Trim('[', ']');
                IPAddress literal;
                if (IPAddress.TryParse(host, out literal)) return new List<IPAddress> { literal };
                return Dns.GetHostAddresses(host).ToList();
            }
            catch (Exception)
            {
                return null;
            }
        }

        static string Quote(string s) { return "'" + s.Replace("'", "''") + "'"; }

        static string List(IEnumerable<string> items) { return "@(" + string.Join(",", items.Select(Quote)) + ")"; }

        public static string BuildQuarantineScript(List<int> ports, List<IPAddress> serverAddresses, out List<string> blocked)
        {
            List<IPAddress> keep = serverAddresses ?? new List<IPAddress>();
            blocked = BlockedRemoteRanges(keep);
            if (serverAddresses == null)
            {
                // The server name did not resolve (Tailscale down?). Leave the
                // tailnet ranges open rather than risk cutting the agent off.
                blocked = BlockedRemoteRanges(new List<IPAddress>())
                    .Where(r => !r.StartsWith("100.") && !r.StartsWith("fc00:")).ToList();
            }
            string portList = List(ports.Select(p => p.ToString()));
            StringBuilder sb = new StringBuilder();
            sb.Append("$ErrorActionPreference='Stop'; $g=").Append(Quote(AgentInfo.FirewallGroup)).Append("; ");
            sb.Append("Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule; ");
            sb.Append("New-NetFirewallRule -DisplayName 'DefendNet Quarantine Outbound' -Group $g -Direction Outbound -Action Block -Protocol TCP ");
            sb.Append("-RemotePort ").Append(portList).Append(" -RemoteAddress ").Append(List(blocked)).Append(" | Out-Null; ");
            sb.Append("New-NetFirewallRule -DisplayName 'DefendNet Quarantine Inbound' -Group $g -Direction Inbound -Action Block -Protocol TCP ");
            sb.Append("-LocalPort ").Append(portList).Append(" | Out-Null");
            return sb.ToString();
        }

        public static string RestoreScript
        {
            get
            {
                return "$g=" + Quote(AgentInfo.FirewallGroup) +
                       "; Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule";
            }
        }

        /// <summary>
        /// Run a firewall script, then count the rules left in the quarantine
        /// group. Returns null on success, else the error text. Success is judged
        /// by that count, not just the exit code: 2 rules after a quarantine,
        /// 0 after a restore.
        /// </summary>
        public static string RunFirewall(string script, int expectedRules)
        {
            int count;
            string error = RunPowerShell(script, out count);
            if (error != null) return error;
            if (count != expectedRules)
                return string.Format("Expected {0} DefendNet firewall rules but found {1}", expectedRules, count);
            return null;
        }

        static string RunPowerShell(string script, out int ruleCount)
        {
            ruleCount = -1;
            // Errors become terminating, and a failure is reported as one plain
            // line on stdout (redirected stderr arrives as CLIXML).
            string wrapped = "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; try { " + script +
                             "; $n = @(Get-NetFirewallRule -Group " + Quote(AgentInfo.FirewallGroup) +
                             " -ErrorAction SilentlyContinue).Count; [Console]::Out.Write('rules=' + $n) }" +
                             " catch { [Console]::Out.Write($_.Exception.Message); exit 1 }";
            ProcessStartInfo psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
                Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped)));
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process p = Process.Start(psi))
            {
                p.StandardError.ReadToEndAsync();
                string stdoutText = p.StandardOutput.ReadToEnd();
                if (!p.WaitForExit(60000))
                {
                    try { p.Kill(); } catch (Exception) { }
                    return "Firewall command timed out";
                }
                if (p.ExitCode != 0) return string.IsNullOrWhiteSpace(stdoutText) ? "Firewall command failed" : stdoutText.Trim();
                Match m = Regex.Match(stdoutText, @"rules=(\d+)");
                if (!m.Success) return "Firewall command gave no result";
                ruleCount = int.Parse(m.Groups[1].Value);
                return null;
            }
        }
    }

    public class EventRow
    {
        public long RecordId;
        public int Id;
        public string TimeCreated;
        public Dictionary<string, object> Data;
        public string Message;
    }

    public static class EventSource
    {
        /// <summary>Highest record ID in the log, or null when the log does not exist.</summary>
        public static long? LatestRecordId(string log)
        {
            try
            {
                EventLogQuery q = new EventLogQuery(log, PathType.LogName, "*");
                q.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(q))
                using (EventRecord rec = reader.ReadEvent())
                {
                    return rec == null ? 0L : rec.RecordId.GetValueOrDefault();
                }
            }
            catch (EventLogNotFoundException)
            {
                return null;
            }
        }

        public static List<EventRow> Read(string log, int[] ids, long afterRecordId, int max, bool withMessage)
        {
            string idClause = string.Join(" or ", ids.Select(i => "EventID=" + i));
            string xpath = string.Format("*[System[({0}) and EventRecordID > {1}]]", idClause, afterRecordId);
            List<EventRow> rows = new List<EventRow>();
            using (EventLogReader reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, xpath)))
            {
                EventRecord rec;
                while (rows.Count < max && (rec = reader.ReadEvent()) != null)
                {
                    using (rec)
                    {
                        EventRow row = new EventRow();
                        row.RecordId = rec.RecordId.GetValueOrDefault();
                        row.Id = rec.Id;
                        row.TimeCreated = (rec.TimeCreated ?? DateTime.Now).ToUniversalTime().ToString("o");
                        row.Data = ParseEventData(rec.ToXml());
                        if (withMessage)
                        {
                            try { row.Message = rec.FormatDescription(); } catch (Exception) { row.Message = null; }
                        }
                        rows.Add(row);
                    }
                }
            }
            rows.Sort((a, b) => a.RecordId.CompareTo(b.RecordId));
            return rows;
        }

        static Dictionary<string, object> ParseEventData(string xml)
        {
            Dictionary<string, object> data = new Dictionary<string, object>();
            XmlDocument doc = new XmlDocument();
            doc.LoadXml(xml);
            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("e", "http://schemas.microsoft.com/win/2004/08/events/event");
            foreach (XmlNode node in doc.SelectNodes("//e:EventData/e:Data", ns))
            {
                XmlAttribute nameAttr = node.Attributes == null ? null : node.Attributes["Name"];
                string name = nameAttr == null || string.IsNullOrWhiteSpace(nameAttr.Value) ? "Value" : nameAttr.Value;
                data[name] = node.InnerText;
            }
            return data;
        }
    }

    /// <summary>Live state of the agent, shown by the tray app. Holds no secrets.</summary>
    public static class Status
    {
        static readonly object Gate = new object();
        static readonly List<Dictionary<string, object>> Activity = new List<Dictionary<string, object>>();
        static DateTime? lastContactUtc;
        static string lastError = "";
        static bool quarantined;
        static int eventsToday;
        static DateTime eventsDay = DateTime.Now.Date;
        public static int Cycles;
        // Sparklines for the tray app: events per minute and server response times.
        static readonly Dictionary<long, int> EventsByMinute = new Dictionary<long, int>();
        static readonly List<int> ResponseMs = new List<int>();
        static Dictionary<string, object> lastCommand;

        static long MinuteNow { get { return DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute; } }

        /// <summary>A quarantine or restore from the dashboard, with the reason the team gave.</summary>
        public static void Command(string action, string reason, string requestedBy)
        {
            lock (Gate)
            {
                lastCommand = new Dictionary<string, object>();
                lastCommand["action"] = action;
                lastCommand["reason"] = reason;
                lastCommand["requested_by"] = requestedBy;
                lastCommand["time"] = DateTime.UtcNow.ToString("o");
            }
        }

        public static void Note(string kind, string text)
        {
            lock (Gate)
            {
                Dictionary<string, object> item = new Dictionary<string, object>();
                item["time"] = DateTime.UtcNow.ToString("o");
                item["kind"] = kind;
                item["text"] = text;
                Activity.Insert(0, item);
                if (Activity.Count > 30) Activity.RemoveAt(Activity.Count - 1);
            }
        }

        /// <summary>The server accepted a heartbeat after <paramref name="ms"/> milliseconds.</summary>
        public static void Contact(int ms)
        {
            lock (Gate)
            {
                if (!lastContactUtc.HasValue) Note("ok", "Connected to the DefendNet server");
                lastContactUtc = DateTime.UtcNow;
                ResponseMs.Add(ms);
                if (ResponseMs.Count > 60) ResponseMs.RemoveAt(0);
            }
        }

        /// <summary>A whole cycle succeeded: clear any earlier problem.</summary>
        public static void Healthy()
        {
            lock (Gate)
            {
                if (lastError.Length > 0) Note("ok", "Working normally again");
                lastError = "";
            }
        }

        public static void Failure(string message)
        {
            lock (Gate)
            {
                if (lastError.Length == 0) Note("warn", "Problem: " + message);
                lastError = message;
            }
        }

        public static void Quarantined(bool value)
        {
            lock (Gate)
            {
                if (value != quarantined)
                    Note(value ? "alert" : "ok", value
                        ? "Quarantined by your security team: connections to other company devices are blocked"
                        : "Quarantine lifted: this laptop is back to normal");
                quarantined = value;
            }
        }

        public static void EventsSent(int count)
        {
            lock (Gate)
            {
                if (DateTime.Now.Date != eventsDay) { eventsDay = DateTime.Now.Date; eventsToday = 0; }
                eventsToday += count;
                long m = MinuteNow;
                int current;
                EventsByMinute.TryGetValue(m, out current);
                EventsByMinute[m] = current + count;
                foreach (long old in EventsByMinute.Keys.Where(k => k < m - 60).ToList()) EventsByMinute.Remove(old);
            }
        }

        public static Dictionary<string, object> Snapshot()
        {
            lock (Gate)
            {
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["last_contact"] = lastContactUtc.HasValue ? lastContactUtc.Value.ToString("o") : null;
                d["last_error"] = lastError.Length > 0 ? lastError : null;
                d["quarantined"] = quarantined;
                d["events_today"] = DateTime.Now.Date == eventsDay ? eventsToday : 0;
                d["activity"] = Activity.ToList();
                d["cycles"] = Cycles;
                long now = MinuteNow;
                List<int> perMinute = new List<int>();
                for (long m = now - 59; m <= now; m++)
                {
                    int c;
                    EventsByMinute.TryGetValue(m, out c);
                    perMinute.Add(c);
                }
                d["events_per_minute"] = perMinute;
                d["response_ms"] = ResponseMs.ToList();
                d["last_command"] = lastCommand;
                return d;
            }
        }
    }

    /// <summary>
    /// Local named pipe the tray app talks to ("\\.\pipe\DefendNetAgent").
    /// One JSON line in, one JSON line out. Any signed-in user may ask for
    /// status, a connection check or send a report; nothing returned is
    /// secret and the telemetry key never leaves the service.
    /// </summary>
    public class StatusPipe
    {
        public const string PipeName = "DefendNetAgent";
        readonly Worker worker;
        readonly WaitHandle stop;
        DateTime lastReportUtc = DateTime.MinValue;

        public StatusPipe(Worker worker, WaitHandle stop)
        {
            this.worker = worker;
            this.stop = stop;
        }

        public void Start()
        {
            Thread t = new Thread(new ThreadStart(Serve));
            t.IsBackground = true;
            t.Name = "DefendNetStatusPipe";
            t.Start();
        }

        static System.IO.Pipes.PipeSecurity Security()
        {
            System.IO.Pipes.PipeSecurity sec = new System.IO.Pipes.PipeSecurity();
            sec.AddAccessRule(new System.IO.Pipes.PipeAccessRule(
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.AuthenticatedUserSid, null),
                System.IO.Pipes.PipeAccessRights.ReadWrite, System.Security.AccessControl.AccessControlType.Allow));
            foreach (System.Security.Principal.WellKnownSidType sid in new[] {
                System.Security.Principal.WellKnownSidType.LocalSystemSid,
                System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
            {
                sec.AddAccessRule(new System.IO.Pipes.PipeAccessRule(
                    new System.Security.Principal.SecurityIdentifier(sid, null),
                    System.IO.Pipes.PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            }
            return sec;
        }

        void Serve()
        {
            while (!stop.WaitOne(0))
            {
                System.IO.Pipes.NamedPipeServerStream pipe;
                try
                {
                    pipe = new System.IO.Pipes.NamedPipeServerStream(PipeName, System.IO.Pipes.PipeDirection.InOut, 4,
                        System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous, 8192, 8192, Security());
                }
                catch (Exception ex)
                {
                    Log.Warn("Status pipe unavailable: " + ex.Message);
                    if (stop.WaitOne(30000)) return;
                    continue;
                }
                using (pipe)
                {
                    // Everything here is inside the try: an error on this background thread
                    // must never take the whole service down.
                    try
                    {
                        IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
                        if (WaitHandle.WaitAny(new WaitHandle[] { stop, ar.AsyncWaitHandle }) == 0) return;
                        pipe.EndWaitForConnection(ar);
                        string user = "";
                        try { user = pipe.GetImpersonationUserName(); } catch (Exception) { }
                        StreamReader reader = new StreamReader(pipe, new UTF8Encoding(false));
                        StreamWriter writer = new StreamWriter(pipe, new UTF8Encoding(false));
                        string line = reader.ReadLine();
                        if (line != null && line.Length <= 16384)
                        {
                            writer.WriteLine(Json.Serialize(Handle(Json.ParseObject(line), user)));
                            writer.Flush();
                            pipe.WaitForPipeDrain();
                        }
                    }
                    catch (Exception ex)
                    {
                        Log.Warn("Status pipe request failed: " + ex.Message);
                    }
                }
            }
        }

        Dictionary<string, object> Handle(Dictionary<string, object> request, string user)
        {
            string cmd = Json.Str(request, "cmd", "status");
            if (cmd == "check")
            {
                int before = Status.Cycles;
                worker.Wake();
                DateTime until = DateTime.UtcNow.AddSeconds(30);
                while (Status.Cycles == before && DateTime.UtcNow < until) Thread.Sleep(200);
            }
            Dictionary<string, object> reply = worker.Describe();
            if (cmd == "report")
            {
                string error = null;
                if ((DateTime.UtcNow - lastReportUtc).TotalSeconds < 20) error = "Please wait a few seconds before sending another report.";
                else error = worker.SendUserReport(Json.Str(request, "category", "other"), Json.Str(request, "text", ""), user);
                if (error == null) lastReportUtc = DateTime.UtcNow;
                reply["report_ok"] = error == null;
                reply["report_error"] = error;
            }
            return reply;
        }
    }

    public class Worker
    {
        readonly string configPath;
        readonly string statePath;
        readonly ManualResetEvent stopSignal = new ManualResetEvent(false);
        readonly AutoResetEvent wakeSignal = new AutoResetEvent(false);
        Thread thread;
        AgentConfig cfg;
        ApiClient api;
        Dictionary<string, object> state;
        string lastError = "";
        bool sysmonInstalled;
        string tailnetIp = "";

        /// <summary>Run the next cycle now (tray "Check connection").</summary>
        public void Wake() { wakeSignal.Set(); }

        /// <summary>Status plus non-secret settings, for the tray app.</summary>
        public Dictionary<string, object> Describe()
        {
            Dictionary<string, object> d = Status.Snapshot();
            AgentConfig c = cfg;
            d["version"] = AgentInfo.Version;
            d["endpoint_id"] = c == null ? AgentInfo.DefaultEndpointId() : c.EndpointId;
            d["server_url"] = c == null ? null : c.ServerUrl;
            d["poll_seconds"] = c == null ? 5 : c.PollSeconds;
            d["sysmon_installed"] = sysmonInstalled;
            d["tailnet_ip"] = tailnetIp.Length > 0 ? tailnetIp : null;
            return d;
        }

        static readonly string[] ReportCategories = { "phishing", "suspicious_program", "slow_or_strange", "lost_device", "other" };

        /// <summary>Send a laptop user's report as a telemetry event. Returns null on success, else a message for the user.</summary>
        public string SendUserReport(string category, string text, string user)
        {
            if (api == null || cfg == null) return "The agent is still starting. Try again in a moment.";
            text = (text ?? "").Trim();
            if (text.Length < 3) return "Please describe what happened.";
            if (text.Length > 2000) text = text.Substring(0, 2000);
            if (!ReportCategories.Contains(category)) category = "other";

            Dictionary<string, object> raw = new Dictionary<string, object>();
            raw["category"] = category;
            raw["description"] = text;
            raw["reported_by"] = user;
            raw["provenance"] = "laptop_user_report";

            Dictionary<string, object> evt = new Dictionary<string, object>();
            evt["event_id"] = "report-" + Guid.NewGuid().ToString("N");
            evt["timestamp"] = DateTime.UtcNow.ToString("o");
            evt["source_node"] = cfg.EndpointId;
            evt["target_node"] = cfg.EndpointId;
            evt["event_type"] = "user_report";
            evt["confidence"] = 0.5;
            evt["blocked"] = false;
            evt["reached_critical"] = false;
            evt["raw"] = raw;
            try
            {
                PostEvents(new List<object> { evt });
            }
            catch (Exception ex)
            {
                return "The report could not be sent: " + ex.Message;
            }
            Status.Note("ok", "You sent a report to the security team");
            Log.Info("User report sent (" + category + ")");
            return null;
        }

        public Worker(string configPath)
        {
            this.configPath = configPath;
            statePath = Path.Combine(Path.GetDirectoryName(configPath), "state.json");
        }

        public void Start()
        {
            thread = new Thread(new ThreadStart(Run));
            thread.IsBackground = true;
            thread.Name = "DefendNetAgent";
            thread.Start();
            new StatusPipe(this, stopSignal).Start();
        }

        public void Stop()
        {
            stopSignal.Set();
            if (thread != null) thread.Join(30000);
        }

        public void Run() { Run(false); }

        public void Run(bool once)
        {
            Log.Info(string.Format("DefendNet Agent {0} starting", AgentInfo.Version));
            while (!stopSignal.WaitOne(0))
            {
                try
                {
                    if (cfg == null)
                    {
                        cfg = AgentConfig.Load(configPath);
                        api = new ApiClient(cfg.ServerUrl, cfg.ApiKey);
                        state = LoadState();
                        Log.Info(string.Format("Server {0}, endpoint {1}, polling every {2}s", cfg.ServerUrl, cfg.EndpointId, cfg.PollSeconds));
                    }
                    Cycle();
                    Status.Healthy();
                    if (lastError.Length > 0) Log.Info("Connection restored");
                    lastError = "";
                }
                catch (Exception ex)
                {
                    string message = ex.Message.Length > 1000 ? ex.Message.Substring(0, 1000) : ex.Message;
                    if (message != lastError) Log.Warn(message);
                    lastError = message;
                    Status.Failure(message);
                    if (api != null)
                    {
                        try { SendHeartbeat(); } catch (Exception) { }
                    }
                }
                Interlocked.Increment(ref Status.Cycles);
                if (once) break;
                WaitHandle.WaitAny(new WaitHandle[] { stopSignal, wakeSignal }, TimeSpan.FromSeconds(cfg == null ? 30 : cfg.PollSeconds));
            }
            Log.Info("DefendNet Agent stopped");
        }

        Dictionary<string, object> LoadState()
        {
            try
            {
                if (File.Exists(statePath)) return Json.ParseObject(File.ReadAllText(statePath, Encoding.UTF8));
            }
            catch (Exception ex)
            {
                Log.Warn("State file unreadable, starting fresh: " + ex.Message);
            }
            return new Dictionary<string, object>();
        }

        void SaveState()
        {
            state["updated_at"] = DateTime.UtcNow.ToString("o");
            string tmp = statePath + ".tmp";
            File.WriteAllText(tmp, Json.Serialize(state), Encoding.UTF8);
            if (File.Exists(statePath)) File.Delete(statePath);
            File.Move(tmp, statePath);
        }

        bool Quarantined { get { return Json.Bool(state, "quarantined", false); } }

        void Cycle()
        {
            SendHeartbeat();
            ProcessCommands();
            // Each source on its own: a Sysmon problem must not stop Defender alerts.
            List<string> errors = new List<string>();
            try { ForwardSysmon(); } catch (Exception ex) { errors.Add("Sysmon: " + ex.Message); }
            try { ForwardDefender(); } catch (Exception ex) { errors.Add("Defender: " + ex.Message); }
            SaveState();
            if (errors.Count > 0) throw new Exception(string.Join(" | ", errors));
        }

        /// <summary>
        /// Send a batch and move the cursor past it. If the server refuses the
        /// batch itself (4xx other than auth / rate limit), send the events one
        /// by one and skip only the refused ones, so one bad event can never
        /// stall forwarding for good. Network errors propagate: the cursor
        /// stays and the events are retried next cycle.
        /// </summary>
        void SendBatch(List<EventRow> batch, Func<EventRow, Dictionary<string, object>> map, string cursorKey)
        {
            try
            {
                PostEvents(batch.Select(r => (object)map(r)).ToList());
                state[cursorKey] = batch[batch.Count - 1].RecordId;
                Status.EventsSent(batch.Count);
                return;
            }
            catch (ApiException ex)
            {
                if (!IsRefusal(ex.Status)) throw;
                Log.Warn(string.Format("Server refused a batch of {0} events ({1}); sending them one by one", batch.Count, ex.Status));
            }
            foreach (EventRow row in batch)
            {
                try
                {
                    PostEvents(new List<object> { map(row) });
                }
                catch (ApiException ex)
                {
                    if (!IsRefusal(ex.Status)) throw;
                    Log.Warn(string.Format("Skipped event record {0} refused by the server: {1}", row.RecordId, ex.Message));
                }
                state[cursorKey] = row.RecordId;
                Status.EventsSent(1);
            }
        }

        static bool IsRefusal(int status)
        {
            return status >= 400 && status < 500 && status != 401 && status != 403 && status != 408 && status != 429;
        }

        void SendHeartbeat()
        {
            string primary, tailnet;
            Network.LocalAddresses(out primary, out tailnet);
            bool sysmon = SysmonInstalled();
            sysmonInstalled = sysmon;
            tailnetIp = tailnet;
            Dictionary<string, object> metadata = new Dictionary<string, object>();
            metadata["protected_ports"] = cfg.ProtectedPorts;
            metadata["telemetry_mode"] = sysmon ? "sysmon_forwarder" : "defender_polling";
            metadata["response_capable"] = true;
            metadata["agent"] = "windows_service";
            metadata["sysmon_installed"] = sysmon;
            if (tailnet.Length > 0) metadata["tailnet_ip"] = tailnet;

            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["endpoint_id"] = cfg.EndpointId;
            payload["hostname"] = Environment.MachineName;
            payload["ip_address"] = primary.Length > 0 ? primary : tailnet;
            payload["topology"] = cfg.Topology;
            payload["agent_version"] = "windows-agent-" + AgentInfo.Version;
            payload["platform"] = AgentInfo.WindowsName();
            payload["quarantined"] = Quarantined;
            payload["last_error"] = lastError.Length > 0 ? lastError : null;
            payload["metadata"] = metadata;
            Stopwatch timer = Stopwatch.StartNew();
            api.Send("POST", "/endpoints/heartbeat", payload);
            Status.Contact((int)timer.ElapsedMilliseconds);
            Status.Quarantined(Quarantined);
        }

        static bool SysmonInstalled()
        {
            foreach (ServiceController sc in ServiceController.GetServices())
            {
                using (sc)
                {
                    if (sc.ServiceName.Equals("Sysmon64", StringComparison.OrdinalIgnoreCase) ||
                        sc.ServiceName.Equals("Sysmon", StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            return false;
        }

        string EndpointPath { get { return "/endpoints/" + Uri.EscapeDataString(cfg.EndpointId); } }

        void ProcessCommands()
        {
            Dictionary<string, object> body = Json.ParseObject(api.Send("GET", EndpointPath + "/commands/pending", null));
            object list;
            if (!body.TryGetValue("commands", out list) || !(list is IEnumerable)) return;
            foreach (object item in (IEnumerable)list)
            {
                Dictionary<string, object> command = item as Dictionary<string, object>;
                if (command == null) continue;
                string commandId = Json.Str(command, "command_id", "");
                string action = Json.Str(command, "action", "");
                Status.Command(action, Json.Str(command, "reason", null), Json.Str(command, "requested_by", null));
                if (commandId.Length == 0) continue;

                Dictionary<string, object> result = new Dictionary<string, object>();
                string error = ApplyCommand(command, action, result);
                bool ok = error == null;
                if (ok) state["quarantined"] = Json.Bool(result, "quarantined", Quarantined);
                Status.Quarantined(Quarantined);
                SaveState();

                Dictionary<string, object> ack = new Dictionary<string, object>();
                ack["status"] = ok ? "succeeded" : "failed";
                ack["quarantined"] = Quarantined;
                ack["result"] = result;
                ack["error_message"] = error;
                api.Send("POST", EndpointPath + "/commands/" + Uri.EscapeDataString(commandId) + "/ack", ack);
                Log.Info(string.Format("Command {0} {1}: {2}", action, commandId, ok ? "succeeded" : "failed: " + error));
            }
        }

        string ApplyCommand(Dictionary<string, object> command, string action, Dictionary<string, object> result)
        {
            if (action == "quarantine")
            {
                List<int> ports = cfg.ProtectedPorts;
                object parameters;
                if (command.TryGetValue("parameters", out parameters) && parameters is IDictionary<string, object>)
                {
                    object requested;
                    if (((IDictionary<string, object>)parameters).TryGetValue("protected_ports", out requested))
                    {
                        List<int> parsed = Json.Ports(requested);
                        if (parsed.Count > 0) ports = parsed;
                    }
                }
                if (ports.Count == 0) return "No protected ports were supplied";
                List<IPAddress> server = Quarantine.ServerAddresses(cfg.ServerUrl);
                List<string> blocked;
                string script = Quarantine.BuildQuarantineScript(ports, server, out blocked);
                string error = Quarantine.RunFirewall(script, 2);
                if (error != null) return error;
                result["protected_ports"] = ports;
                result["firewall_group"] = AgentInfo.FirewallGroup;
                result["quarantined"] = true;
                result["outbound_blocked_to"] = "private and tailnet networks";
                result["server_kept_reachable"] = server == null ? new List<string>() : server.Select(a => a.ToString()).ToList();
                return null;
            }
            if (action == "restore")
            {
                string error = Quarantine.RunFirewall(Quarantine.RestoreScript, 0);
                if (error != null) return error;
                result["firewall_group"] = AgentInfo.FirewallGroup;
                result["quarantined"] = false;
                return null;
            }
            return "Unsupported response action: " + action;
        }

        /// <summary>
        /// Start from "now" the first time a log is seen, so installing the agent
        /// does not upload the laptop's whole event history.
        /// </summary>
        bool EnsureCursor(string log, string key)
        {
            if (state.ContainsKey(key)) return true;
            long? latest = EventSource.LatestRecordId(log);
            if (!latest.HasValue) return false;
            state[key] = latest.Value;
            Log.Info(string.Format("Watching {0} from record {1}", log, latest.Value));
            return true;
        }

        void ForwardSysmon()
        {
            const string key = "last_record_id";
            if (!EnsureCursor(AgentInfo.SysmonLog, key)) return;
            long last = Json.Long(state, key, 0);
            List<EventRow> rows = EventSource.Read(AgentInfo.SysmonLog, AgentInfo.SysmonEventIds, last, cfg.BatchSize * 8, false);
            for (int i = 0; i < rows.Count; i += cfg.BatchSize)
                SendBatch(rows.Skip(i).Take(cfg.BatchSize).ToList(), MapSysmon, key);
            if (rows.Count > 0) Log.Info(string.Format("Sent {0} Sysmon events", rows.Count));
        }

        void ForwardDefender()
        {
            const string key = "last_defender_record_id";
            if (!EnsureCursor(AgentInfo.DefenderLog, key)) return;
            long last = Json.Long(state, key, 0);
            List<EventRow> rows;
            try
            {
                rows = EventSource.Read(AgentInfo.DefenderLog, AgentInfo.DefenderEventIds, last, cfg.BatchSize * 4, true);
            }
            catch (Exception ex)
            {
                Log.Warn("Microsoft Defender log could not be read: " + ex.Message);
                return;
            }
            for (int i = 0; i < rows.Count; i += cfg.BatchSize)
                SendBatch(rows.Skip(i).Take(cfg.BatchSize).ToList(), MapDefender, key);
            if (rows.Count > 0) Log.Info(string.Format("Sent {0} Defender detections", rows.Count));
        }

        void PostEvents(List<object> events)
        {
            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["source"] = cfg.Source;
            payload["topology"] = cfg.Topology;
            payload["events"] = events;
            api.Send("POST", "/telemetry/ingest", payload);
        }

        Dictionary<string, object> MapSysmon(EventRow e)
        {
            string target = cfg.TargetNode;
            if (e.Id == 3)
            {
                string dst = Json.Str(e.Data, "DestinationIp", "");
                string mapped;
                if (dst.Length > 0 && cfg.IpNodeMap.TryGetValue(dst, out mapped)) target = mapped;
            }
            Dictionary<string, object> raw = new Dictionary<string, object>();
            raw["event_id"] = e.Id;
            raw["record_id"] = e.RecordId;
            raw["event_data"] = e.Data;

            Dictionary<string, object> evt = new Dictionary<string, object>();
            evt["event_id"] = string.Format("sysmon-{0}-{1}", e.RecordId, e.Id);
            evt["timestamp"] = e.TimeCreated;
            evt["source_node"] = cfg.EndpointId;
            evt["target_node"] = target;
            evt["event_type"] = AgentInfo.SysmonEventType(e.Id);
            evt["confidence"] = 1.0;
            evt["blocked"] = false;
            evt["reached_critical"] = false;
            evt["raw"] = raw;
            return evt;
        }

        Dictionary<string, object> MapDefender(EventRow e)
        {
            Dictionary<string, object> raw = new Dictionary<string, object>();
            raw["provider"] = "Microsoft-Windows-Windows Defender";
            raw["windows_event_id"] = e.Id;
            raw["record_id"] = e.RecordId;
            raw["threat_name"] = Json.Str(e.Data, "Threat Name", Json.Str(e.Data, "ThreatName", null));
            raw["severity"] = Json.Str(e.Data, "Severity Name", Json.Str(e.Data, "SeverityName", null));
            raw["path"] = Json.Str(e.Data, "Path", null);
            raw["action"] = Json.Str(e.Data, "Action Name", Json.Str(e.Data, "ActionName", null));
            raw["event_data"] = e.Data;
            raw["message"] = e.Message;

            Dictionary<string, object> evt = new Dictionary<string, object>();
            evt["event_id"] = string.Format("defender-{0}-{1}", e.RecordId, e.Id);
            evt["timestamp"] = e.TimeCreated;
            evt["source_node"] = cfg.EndpointId;
            evt["target_node"] = cfg.EndpointId;
            evt["event_type"] = e.Id == 1116 ? "malware_detected" : "malware_remediated";
            evt["confidence"] = 1.0;
            evt["blocked"] = e.Id == 1117;
            evt["reached_critical"] = false;
            evt["raw"] = raw;
            return evt;
        }
    }

    public class AgentService : ServiceBase
    {
        readonly string configPath;
        Worker worker;

        public AgentService(string configPath)
        {
            this.configPath = configPath;
            ServiceName = AgentInfo.ServiceName;
            CanStop = true;
            CanShutdown = true;
        }

        protected override void OnStart(string[] args)
        {
            worker = new Worker(configPath);
            worker.Start();
        }

        protected override void OnStop()
        {
            // The worker may be mid-request (up to its HTTP timeout); tell Windows to wait.
            try { RequestAdditionalTime(35000); } catch (Exception) { }
            Log.Info("Stop requested by Windows");
            if (worker != null) worker.Stop();
        }

        protected override void OnShutdown() { OnStop(); }
    }

    public static class Program
    {
        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // TLS 1.2
            string configPath = Path.Combine(AgentInfo.DefaultDataDir, "agent.json");
            bool console = false, once = false, printQuarantine = false;
            List<string> rest = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a == "--console") console = true;
                else if (a == "--once") once = true;
                else if (a == "--print-quarantine") printQuarantine = true;
                else if (a == "--config" && i + 1 < args.Length) configPath = Path.GetFullPath(args[++i]);
                else rest.Add(a);
            }

            if (printQuarantine) return PrintQuarantine(configPath, rest);

            Log.Init(Path.GetDirectoryName(configPath));
            Log.CatchCrashes();
            if (!console && !Environment.UserInteractive)
            {
                ServiceBase.Run(new AgentService(configPath));
                return 0;
            }

            Log.ToConsole = true;
            if (!File.Exists(configPath))
            {
                Console.Error.WriteLine("No configuration at " + configPath + ". Install the agent with DefendNetSetup.exe.");
                return 2;
            }
            Worker worker = new Worker(configPath);
            if (once)
            {
                worker.Run(true);
                return 0;
            }
            ManualResetEvent cancelled = new ManualResetEvent(false);
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; cancelled.Set(); };
            Console.WriteLine("Running in this window. Press Ctrl+C to stop.");
            worker.Start();
            cancelled.WaitOne();
            worker.Stop();
            return 0;
        }

        static int PrintQuarantine(string configPath, List<string> rest)
        {
            string serverUrl = null;
            List<int> ports = new List<int> { 22, 80, 443, 445, 3389, 5432 };
            foreach (string a in rest)
            {
                if (a.StartsWith("http://") || a.StartsWith("https://")) serverUrl = a;
                else
                {
                    List<int> parsed = Json.Ports(a.Split(','));
                    if (parsed.Count > 0) ports = parsed;
                }
            }
            if (serverUrl == null && File.Exists(configPath)) serverUrl = AgentConfig.Load(configPath).ServerUrl;
            if (serverUrl == null)
            {
                Console.Error.WriteLine("Pass the server URL, e.g. --print-quarantine https://office-pc.tailnet.ts.net");
                return 2;
            }
            List<IPAddress> server = Quarantine.ServerAddresses(serverUrl);
            List<string> blocked;
            string script = Quarantine.BuildQuarantineScript(ports, server, out blocked);
            Console.WriteLine("Server addresses kept reachable: " +
                (server == null ? "(name did not resolve; tailnet ranges left open)" : string.Join(", ", server.Select(s => s.ToString()))));
            Console.WriteLine("Outbound TCP blocked on ports " + string.Join(",", ports) + " to:");
            foreach (string r in blocked) Console.WriteLine("  " + r);
            Console.WriteLine();
            Console.WriteLine(script);
            return 0;
        }
    }
}
