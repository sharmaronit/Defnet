// DefendNet tray app: what the laptop user sees.
//
// Lives in the notification area, shows whether the laptop is protected,
// offline or quarantined, raises a notification when that changes, and lets
// the user check the connection or report a problem to the security team.
// It talks to the agent service over the local pipe \\.\pipe\DefendNetAgent
// and never sees the telemetry key.
//
//   DefendNetTray.exe          start in the tray (run at sign-in)
//   DefendNetTray.exe --show   start and open the window
//
// Compiled together with Agent.cs (for Json and StatusPipe.PipeName).
// C# 5 only.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using DefendNet.Agent;

namespace DefendNet.Tray
{
    public enum Health { Unknown, Protected, Degraded, Offline, Quarantined, AgentStopped }

    /// <summary>Monochrome UI; colour only marks status, matching the dashboard.</summary>
    public static class Theme
    {
        public static readonly Color Ink = Color.FromArgb(10, 10, 10);
        public static readonly Color Muted = Color.FromArgb(110, 110, 110);
        public static readonly Color Line = Color.FromArgb(229, 229, 229);
        public static readonly Color Surface = Color.FromArgb(250, 250, 250);
        public static readonly Color Ok = Color.FromArgb(13, 148, 136);
        public static readonly Color Warn = Color.FromArgb(217, 119, 6);
        public static readonly Color Alert = Color.FromArgb(225, 29, 72);
        public static readonly Color Idle = Color.FromArgb(160, 160, 160);

        public static Font Ui(float size, FontStyle style = FontStyle.Regular)
        {
            return new Font("Segoe UI", size, style, GraphicsUnit.Point);
        }

        public static Color Of(Health h)
        {
            switch (h)
            {
                case Health.Protected: return Ok;
                case Health.Degraded:
                case Health.Offline: return Warn;
                case Health.Quarantined:
                case Health.AgentStopped: return Alert;
                default: return Idle;
            }
        }

        public static Color OfKind(string kind)
        {
            if (kind == "alert") return Alert;
            if (kind == "warn") return Warn;
            return Ok;
        }
    }

    /// <summary>Talks to the agent service. Every call blocks: use from a background thread.</summary>
    public static class AgentLink
    {
        public static Dictionary<string, object> Ask(Dictionary<string, object> request, int connectMs)
        {
            // Identification lets the service read who sent a report (never act as them).
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", StatusPipe.PipeName, PipeDirection.InOut,
                       PipeOptions.None, System.Security.Principal.TokenImpersonationLevel.Identification))
            {
                pipe.Connect(connectMs);
                StreamWriter writer = new StreamWriter(pipe, new UTF8Encoding(false));
                StreamReader reader = new StreamReader(pipe, new UTF8Encoding(false));
                writer.WriteLine(Json.Serialize(request));
                writer.Flush();
                string line = reader.ReadLine();
                return Json.ParseObject(line);
            }
        }

        public static Dictionary<string, object> Command(string cmd)
        {
            Dictionary<string, object> r = new Dictionary<string, object>();
            r["cmd"] = cmd;
            return Ask(r, 1500);
        }
    }

    /// <summary>One reading of the agent, turned into what the user should see.</summary>
    public class Reading
    {
        public Dictionary<string, object> Data;
        public Health Health;
        public string Title;
        public string Detail;

        public static Reading From(Dictionary<string, object> data)
        {
            Reading r = new Reading();
            r.Data = data;
            if (data == null)
            {
                r.Health = Health.AgentStopped;
                r.Title = "Protection is not running";
                r.Detail = "The DefendNet service on this laptop is stopped. Restart the laptop; if this stays, contact IT.";
                return r;
            }
            DateTime? contact = Time(data, "last_contact");
            int poll = (int)Json.Long(data, "poll_seconds", 5);
            bool fresh = contact.HasValue && (DateTime.UtcNow - contact.Value).TotalSeconds < Math.Max(30, poll * 6);
            string error = Json.Str(data, "last_error", "");
            if (Json.Bool(data, "quarantined", false))
            {
                r.Health = Health.Quarantined;
                r.Title = "Quarantined by your security team";
                r.Detail = "Connections from this laptop to other company devices are blocked while the team investigates. " +
                           "The internet still works. Please contact IT.";
            }
            else if (!fresh)
            {
                r.Health = contact.HasValue || error.Length > 0 ? Health.Offline : Health.Unknown;
                r.Title = r.Health == Health.Unknown ? "Connecting..." : "Not connected to the server";
                r.Detail = r.Health == Health.Unknown
                    ? "The agent is starting and contacting the DefendNet server."
                    : "This laptop cannot reach the DefendNet server. Check that Tailscale is connected and you are online. " +
                      "Activity is kept and sent once the connection is back.";
            }
            else if (error.Length > 0)
            {
                r.Health = Health.Degraded;
                r.Title = "Connected, with a problem";
                r.Detail = "This laptop is reporting in, but part of the protection is not working. " +
                           "The details have been sent to IT; see Recent activity below.";
            }
            else
            {
                r.Health = Health.Protected;
                r.Title = "Protected";
                r.Detail = "This laptop is reporting to your company's DefendNet server. Nothing needs your attention.";
            }
            return r;
        }

        public static DateTime? Time(IDictionary<string, object> d, string key)
        {
            string s = Json.Str(d, key, "");
            DateTime t;
            if (s.Length > 0 && DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t)) return t;
            return null;
        }

        public static string Ago(DateTime? utc)
        {
            if (!utc.HasValue) return "never";
            double s = (DateTime.UtcNow - utc.Value).TotalSeconds;
            if (s < 10) return "just now";
            if (s < 60) return string.Format("{0:0} s ago", s);
            if (s < 3600) return string.Format("{0:0} min ago", s / 60);
            if (s < 86400) return string.Format("{0:0} h ago", s / 3600);
            return utc.Value.ToLocalTime().ToString("d MMM, HH:mm");
        }
    }

    public static class Icons
    {
        /// <summary>Black shield with a status dot, drawn at any size (tray, window, taskbar).</summary>
        public static Icon Shield(Health h, int size)
        {
            using (Bitmap bmp = new Bitmap(size, size))
            {
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    float s = size;
                    using (GraphicsPath p = new GraphicsPath())
                    {
                        p.AddLines(new[]
                        {
                            new PointF(s * 0.5f, s * 0.04f), new PointF(s * 0.9f, s * 0.18f), new PointF(s * 0.86f, s * 0.56f),
                            new PointF(s * 0.5f, s * 0.96f), new PointF(s * 0.14f, s * 0.56f), new PointF(s * 0.1f, s * 0.18f),
                        });
                        p.CloseFigure();
                        using (SolidBrush b = new SolidBrush(Theme.Ink)) g.FillPath(b, p);
                        using (Pen pen = new Pen(Color.White, Math.Max(1f, s / 16f))) g.DrawPath(pen, p);
                    }
                    float d = s * 0.46f;
                    RectangleF dot = new RectangleF(s - d - 0.5f, s - d - 0.5f, d, d);
                    using (SolidBrush b = new SolidBrush(Theme.Of(h))) g.FillEllipse(b, dot);
                    using (Pen pen = new Pen(Color.White, Math.Max(1f, s / 16f))) g.DrawEllipse(pen, dot);
                }
                IntPtr handle = bmp.GetHicon();
                Icon icon = (Icon)Icon.FromHandle(handle).Clone();
                DestroyIcon(handle);
                return icon;
            }
        }

        [DllImport("user32.dll")]
        static extern bool DestroyIcon(IntPtr handle);
    }

    /// <summary>Round status badge with a glyph: check, exclamation, or cross.</summary>
    public class StatusBadge : Control
    {
        Health health = Health.Unknown;

        public StatusBadge()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }

        public Health Health
        {
            get { return health; }
            set { health = value; Invalidate(); }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            float s = Math.Min(Width, Height) - 1;
            using (SolidBrush b = new SolidBrush(Theme.Of(health))) g.FillEllipse(b, 0, 0, s, s);
            using (Pen pen = new Pen(Color.White, s / 11f))
            {
                pen.StartCap = pen.EndCap = LineCap.Round;
                if (health == Health.Protected)
                {
                    g.DrawLines(pen, new[] { new PointF(s * 0.28f, s * 0.52f), new PointF(s * 0.44f, s * 0.67f), new PointF(s * 0.73f, s * 0.36f) });
                }
                else if (health == Health.Quarantined || health == Health.AgentStopped)
                {
                    g.DrawLine(pen, s * 0.33f, s * 0.33f, s * 0.67f, s * 0.67f);
                    g.DrawLine(pen, s * 0.67f, s * 0.33f, s * 0.33f, s * 0.67f);
                }
                else if (health == Health.Unknown)
                {
                    for (int i = 0; i < 3; i++) g.FillEllipse(Brushes.White, s * (0.3f + i * 0.16f) - s * 0.04f, s * 0.46f, s * 0.08f, s * 0.08f);
                }
                else
                {
                    g.DrawLine(pen, s * 0.5f, s * 0.27f, s * 0.5f, s * 0.56f);
                    g.FillEllipse(Brushes.White, s * 0.5f - s * 0.05f, s * 0.67f, s * 0.1f, s * 0.1f);
                }
            }
        }
    }

    public class FlatButton : Button
    {
        public FlatButton(string text, bool primary)
        {
            Text = text;
            FlatStyle = FlatStyle.Flat;
            Font = Theme.Ui(9.75f, primary ? FontStyle.Bold : FontStyle.Regular);
            Cursor = Cursors.Hand;
            BackColor = primary ? Theme.Ink : Color.White;
            ForeColor = primary ? Color.White : Theme.Ink;
            FlatAppearance.BorderColor = primary ? Theme.Ink : Color.FromArgb(200, 200, 200);
            FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(45, 45, 45) : Color.FromArgb(242, 242, 242);
            FlatAppearance.MouseDownBackColor = primary ? Color.FromArgb(70, 70, 70) : Color.FromArgb(232, 232, 232);
            UseVisualStyleBackColor = false;
        }
    }

    public class StatusWindow : Form
    {
        readonly StatusBadge badge = new StatusBadge();
        readonly Label title = new Label();
        readonly Label detail = new Label();
        readonly Dictionary<string, Label> values = new Dictionary<string, Label>();
        readonly ListBox activity = new ListBox();
        readonly FlatButton check = new FlatButton("Check connection", true);
        readonly FlatButton report = new FlatButton("Report a problem", false);
        readonly Label version = new Label();
        readonly Label footer = new Label();
        public event EventHandler CheckRequested;
        public event EventHandler ReportRequested;

        static readonly string[][] Rows =
        {
            new[] { "endpoint", "Laptop name" },
            new[] { "server", "Server" },
            new[] { "tailnet", "Tailscale address" },
            new[] { "contact", "Last contact" },
            new[] { "sysmon", "Live detection" },
            new[] { "events", "Events sent today" },
        };

        public StatusWindow()
        {
            Text = "DefendNet";
            Icon = Icons.Shield(Health.Unknown, 32);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96f, 96f);
            Font = Theme.Ui(9.75f);
            BackColor = Color.White;
            ForeColor = Theme.Ink;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.Manual;
            ClientSize = new Size(440, 640);
            Rectangle area = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(area.Right - Width - 16, area.Bottom - Height - 16);

            Panel header = new Panel();
            header.BackColor = Theme.Ink;
            header.SetBounds(0, 0, 440, 52);
            Label brand = new Label();
            brand.Text = "DefendNet";
            brand.ForeColor = Color.White;
            brand.Font = Theme.Ui(13f, FontStyle.Bold);
            brand.SetBounds(20, 13, 200, 26);
            version.ForeColor = Color.FromArgb(160, 160, 160);
            version.Font = Theme.Ui(8.5f);
            version.TextAlign = ContentAlignment.MiddleRight;
            version.SetBounds(240, 17, 180, 20);
            header.Controls.Add(brand);
            header.Controls.Add(version);

            badge.SetBounds(20, 72, 44, 44);
            title.Font = Theme.Ui(15f, FontStyle.Bold);
            title.SetBounds(76, 70, 344, 28);
            title.AutoEllipsis = true;
            detail.ForeColor = Theme.Muted;
            detail.SetBounds(76, 100, 344, 66);

            Panel details = new Panel();
            details.BackColor = Theme.Surface;
            details.SetBounds(20, 176, 400, 8 + Rows.Length * 28);
            details.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen pen = new Pen(Theme.Line)) e.Graphics.DrawRectangle(pen, 0, 0, details.Width - 1, details.Height - 1);
            };
            for (int i = 0; i < Rows.Length; i++)
            {
                Label name = new Label();
                name.Text = Rows[i][1];
                name.ForeColor = Theme.Muted;
                name.BackColor = Color.Transparent;
                name.SetBounds(14, 8 + i * 28, 150, 22);
                name.TextAlign = ContentAlignment.MiddleLeft;
                Label value = new Label();
                value.BackColor = Color.Transparent;
                value.SetBounds(164, 8 + i * 28, 224, 22);
                value.TextAlign = ContentAlignment.MiddleRight;
                value.AutoEllipsis = true;
                value.Text = "–";
                values[Rows[i][0]] = value;
                details.Controls.Add(name);
                details.Controls.Add(value);
            }

            int y = details.Bottom + 16;
            check.SetBounds(20, y, 194, 36);
            report.SetBounds(226, y, 194, 36);
            check.Click += delegate { if (CheckRequested != null) CheckRequested(this, EventArgs.Empty); };
            report.Click += delegate { if (ReportRequested != null) ReportRequested(this, EventArgs.Empty); };

            Label recent = new Label();
            recent.Text = "Recent activity";
            recent.Font = Theme.Ui(9.75f, FontStyle.Bold);
            recent.SetBounds(20, y + 54, 400, 20);

            activity.SetBounds(20, y + 78, 400, 640 - (y + 78) - 40);
            activity.BorderStyle = BorderStyle.None;
            activity.DrawMode = DrawMode.OwnerDrawFixed;
            activity.ItemHeight = 30;
            activity.IntegralHeight = false;
            activity.SelectionMode = SelectionMode.None;
            activity.DrawItem += DrawActivity;


            footer.Text = "Closing this window keeps protection running in the background.";
            footer.ForeColor = Theme.Muted;
            footer.Font = Theme.Ui(8.5f);
            footer.SetBounds(20, 612, 400, 18);

            Controls.AddRange(new Control[] { header, badge, title, detail, details, check, report, recent, activity, footer });
        }

        public void SetBusy(bool busy)
        {
            check.Enabled = !busy;
            check.Text = busy ? "Checking..." : "Check connection";
        }

        public void Render(Reading r)
        {
            Icon = Icons.Shield(r.Health, 32);
            badge.Health = r.Health;
            title.Text = r.Title;
            title.ForeColor = r.Health == Health.Quarantined ? Theme.Alert : Theme.Ink;
            footer.Visible = r.Health != Health.AgentStopped;
            detail.Text = r.Detail;
            Dictionary<string, object> d = r.Data;
            if (d == null)
            {
                foreach (Label l in values.Values) l.Text = "–";
                activity.Items.Clear();
                version.Text = "";
                report.Enabled = false;
                return;
            }
            report.Enabled = true;
            version.Text = "Agent " + Json.Str(d, "version", "");
            values["endpoint"].Text = Json.Str(d, "endpoint_id", "–");
            string server = Json.Str(d, "server_url", "–");
            values["server"].Text = server.Replace("https://", "").Replace("http://", "");
            values["tailnet"].Text = Json.Str(d, "tailnet_ip", "not connected");
            values["contact"].Text = Reading.Ago(Reading.Time(d, "last_contact"));
            values["sysmon"].Text = Json.Bool(d, "sysmon_installed", false) ? "On (Sysmon)" : "Defender alerts only";
            values["events"].Text = Json.Long(d, "events_today", 0).ToString("N0");

            object items;
            activity.BeginUpdate();
            activity.Items.Clear();
            if (d.TryGetValue("activity", out items) && items is IEnumerable)
                foreach (object item in (IEnumerable)items)
                    if (item is Dictionary<string, object>) activity.Items.Add(item);
            if (activity.Items.Count == 0) activity.Items.Add(new Dictionary<string, object> { { "kind", "ok" }, { "text", "No activity yet" } });
            activity.EndUpdate();
        }

        void DrawActivity(object sender, DrawItemEventArgs e)
        {
            if (e.Index < 0) return;
            Dictionary<string, object> item = (Dictionary<string, object>)activity.Items[e.Index];
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            using (SolidBrush bg = new SolidBrush(Color.White)) g.FillRectangle(bg, e.Bounds);
            Rectangle b = e.Bounds;
            using (SolidBrush dot = new SolidBrush(Theme.OfKind(Json.Str(item, "kind", "ok"))))
                g.FillEllipse(dot, b.Left + 2, b.Top + b.Height / 2 - 4, 8, 8);
            string when = Reading.Ago(Reading.Time(item, "time"));
            if (Json.Str(item, "time", "").Length == 0) when = "";
            Size whenSize = TextRenderer.MeasureText(when, Theme.Ui(8.5f));
            TextRenderer.DrawText(g, Json.Str(item, "text", ""), Font,
                new Rectangle(b.Left + 18, b.Top, b.Width - 26 - whenSize.Width, b.Height), Theme.Ink,
                TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            TextRenderer.DrawText(g, when, Theme.Ui(8.5f), new Rectangle(b.Right - whenSize.Width - 2, b.Top, whenSize.Width, b.Height),
                Theme.Muted, TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
            using (Pen line = new Pen(Theme.Line)) g.DrawLine(line, b.Left, b.Bottom - 1, b.Right, b.Bottom - 1);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
            }
            base.OnFormClosing(e);
        }
    }

    public class ReportDialog : Form
    {
        static readonly string[][] Categories =
        {
            new[] { "phishing", "A suspicious email, message or link" },
            new[] { "suspicious_program", "A program, pop-up or file I don't recognise" },
            new[] { "slow_or_strange", "The laptop is slow or behaving strangely" },
            new[] { "lost_device", "The laptop was lost or stolen" },
            new[] { "other", "Something else" },
        };

        readonly List<RadioButton> options = new List<RadioButton>();
        readonly TextBox text = new TextBox();
        readonly FlatButton send = new FlatButton("Send report", true);
        readonly Label status = new Label();

        public ReportDialog()
        {
            Text = "Report a problem";
            Icon = Icons.Shield(Health.Protected, 32);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96f, 96f);
            Font = Theme.Ui(9.75f);
            BackColor = Color.White;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            ShowInTaskbar = true;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(440, 470);

            Label heading = new Label();
            heading.Text = "Tell your security team";
            heading.Font = Theme.Ui(14f, FontStyle.Bold);
            heading.SetBounds(20, 16, 400, 28);
            Label intro = new Label();
            intro.Text = "Your report goes straight to the DefendNet dashboard with this laptop's name. Don't type passwords.";
            intro.ForeColor = Theme.Muted;
            intro.SetBounds(20, 48, 400, 38);

            Label what = new Label();
            what.Text = "What kind of problem?";
            what.Font = Theme.Ui(9.75f, FontStyle.Bold);
            what.SetBounds(20, 94, 400, 20);
            for (int i = 0; i < Categories.Length; i++)
            {
                RadioButton rb = new RadioButton();
                rb.Text = Categories[i][1];
                rb.Tag = Categories[i][0];
                rb.SetBounds(22, 118 + i * 26, 400, 24);
                rb.Checked = i == 0;
                options.Add(rb);
            }

            Label describe = new Label();
            describe.Text = "What happened?";
            describe.Font = Theme.Ui(9.75f, FontStyle.Bold);
            describe.SetBounds(20, 254, 400, 20);
            text.Multiline = true;
            text.ScrollBars = ScrollBars.Vertical;
            text.MaxLength = 2000;
            text.SetBounds(20, 278, 400, 110);

            status.ForeColor = Theme.Muted;
            status.SetBounds(20, 396, 400, 20);

            send.SetBounds(220, 424, 200, 34);
            FlatButton cancel = new FlatButton("Cancel", false);
            cancel.SetBounds(110, 424, 100, 34);
            cancel.Click += delegate { Close(); };
            send.Click += delegate { Send(); };
            CancelButton = cancel;

            Controls.AddRange(new Control[] { heading, intro, what, describe, text, status, send, cancel });
            foreach (RadioButton rb in options) Controls.Add(rb);
        }

        void Send()
        {
            string category = "other";
            foreach (RadioButton rb in options) if (rb.Checked) category = (string)rb.Tag;
            string body = text.Text.Trim();
            if (body.Length < 3)
            {
                status.ForeColor = Theme.Alert;
                status.Text = "Please describe what happened.";
                text.Focus();
                return;
            }
            send.Enabled = false;
            send.Text = "Sending...";
            status.ForeColor = Theme.Muted;
            status.Text = "";
            Thread t = new Thread(delegate()
            {
                string error;
                try
                {
                    Dictionary<string, object> request = new Dictionary<string, object>();
                    request["cmd"] = "report";
                    request["category"] = category;
                    request["text"] = body;
                    Dictionary<string, object> reply = AgentLink.Ask(request, 3000);
                    error = Json.Bool(reply, "report_ok", false) ? null : Json.Str(reply, "report_error", "The report could not be sent.");
                }
                catch (Exception)
                {
                    error = "The DefendNet service is not running, so the report could not be sent. Contact IT directly.";
                }
                BeginInvoke(new Action(delegate
                {
                    if (error == null)
                    {
                        MessageBox.Show(this, "Thank you. Your security team has your report.", "Report sent", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Close();
                        return;
                    }
                    status.ForeColor = Theme.Alert;
                    status.Text = error;
                    send.Enabled = true;
                    send.Text = "Send report";
                }));
            });
            t.IsBackground = true;
            t.Start();
        }
    }

    public class TrayContext : ApplicationContext
    {
        readonly NotifyIcon tray = new NotifyIcon();
        readonly StatusWindow window = new StatusWindow();
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        readonly Dictionary<Health, Icon> iconCache = new Dictionary<Health, Icon>();
        Reading current;
        Health? announced;
        DateTime offlineSinceUtc = DateTime.MaxValue;
        int busy;

        public TrayContext(bool show)
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem open = new ToolStripMenuItem("Open DefendNet", null, delegate { ShowWindow(); });
            open.Font = new Font(open.Font, FontStyle.Bold);
            menu.Items.Add(open);
            menu.Items.Add("Check connection", null, delegate { Check(); });
            menu.Items.Add("Report a problem...", null, delegate { OpenReport(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Hide this icon", null, delegate { Quit(); });

            tray.ContextMenuStrip = menu;
            tray.Icon = IconFor(Health.Unknown);
            tray.Text = "DefendNet";
            tray.Visible = true;
            tray.MouseClick += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) ShowWindow(); };
            tray.BalloonTipClicked += delegate { ShowWindow(); };

            window.CheckRequested += delegate { Check(); };
            window.ReportRequested += delegate { OpenReport(); };
            window.Render(Reading.From(null));
            window.CreateControl();
            IntPtr force = window.Handle; // create the handle so BeginInvoke works while hidden

            timer.Interval = 3000;
            timer.Tick += delegate { Refresh(false); };
            timer.Start();
            Refresh(false);
            if (show) ShowWindow();
        }

        Icon IconFor(Health h)
        {
            Icon icon;
            if (!iconCache.TryGetValue(h, out icon))
            {
                icon = Icons.Shield(h, SystemInformation.SmallIconSize.Width);
                iconCache[h] = icon;
            }
            return icon;
        }

        public void ShowWindow()
        {
            window.Show();
            if (window.WindowState == FormWindowState.Minimized) window.WindowState = FormWindowState.Normal;
            window.Activate();
            Refresh(false);
        }

        void Check()
        {
            ShowWindow();
            window.SetBusy(true);
            Refresh(true);
        }

        void OpenReport()
        {
            foreach (Form f in Application.OpenForms)
            {
                if (f is ReportDialog) { f.Activate(); return; }
            }
            new ReportDialog().Show();
        }

        void Refresh(bool check)
        {
            if (Interlocked.Exchange(ref busy, 1) == 1 && !check) return;
            Thread t = new Thread(delegate()
            {
                Dictionary<string, object> data;
                try { data = AgentLink.Command(check ? "check" : "status"); }
                catch (Exception) { data = null; }
                Interlocked.Exchange(ref busy, 0);
                try { window.BeginInvoke(new Action(delegate { Apply(Reading.From(data), check); })); }
                catch (InvalidOperationException) { }
            });
            t.IsBackground = true;
            t.Start();
        }

        void Apply(Reading r, bool afterCheck)
        {
            current = r;
            if (afterCheck) window.SetBusy(false);
            tray.Icon = IconFor(r.Health);
            string tip = "DefendNet: " + r.Title;
            tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
            window.Render(r);
            Announce(r);
        }

        /// <summary>Notify on meaningful changes only; brief network blips stay quiet.</summary>
        void Announce(Reading r)
        {
            Health h = r.Health;
            if (h == Health.Offline)
            {
                if (offlineSinceUtc == DateTime.MaxValue) offlineSinceUtc = DateTime.UtcNow;
                if ((DateTime.UtcNow - offlineSinceUtc).TotalSeconds < 90) return;
            }
            else
            {
                offlineSinceUtc = DateTime.MaxValue;
            }
            if (h == Health.Unknown || h == Health.Degraded) return;
            if (announced.HasValue && announced.Value == h) return;
            Health? previous = announced;
            announced = h;
            if (!previous.HasValue && h == Health.Protected) return; // normal start: stay quiet

            if (h == Health.Quarantined)
                tray.ShowBalloonTip(10000, "This laptop has been quarantined", "Your security team blocked connections to other company devices. Please contact IT.", ToolTipIcon.Warning);
            else if (h == Health.Protected && previous == Health.Quarantined)
                tray.ShowBalloonTip(6000, "Quarantine lifted", "This laptop is back to normal.", ToolTipIcon.Info);
            else if (h == Health.Protected)
                tray.ShowBalloonTip(4000, "DefendNet is connected", "This laptop is reporting to the server again.", ToolTipIcon.Info);
            else if (h == Health.Offline)
                tray.ShowBalloonTip(6000, "DefendNet cannot reach the server", "Check that Tailscale is connected. Activity will be sent once you're back online.", ToolTipIcon.Warning);
            else if (h == Health.AgentStopped)
                tray.ShowBalloonTip(6000, "DefendNet protection is not running", "Restart the laptop. If this stays, contact IT.", ToolTipIcon.Error);
        }

        void Quit()
        {
            if (MessageBox.Show("Hide the DefendNet icon? Protection keeps running in the background; the icon returns when you next sign in.",
                    "DefendNet", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return;
            timer.Stop();
            tray.Visible = false;
            tray.Dispose();
            ExitThread();
        }
    }

    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            bool show = Array.Exists(args, a => a.Equals("--show", StringComparison.OrdinalIgnoreCase));
            // Open the window the first time each user signs in after install, so they see what was added.
            try
            {
                using (Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\DefendNet"))
                {
                    if (key.GetValue("TrayIntroduced") == null)
                    {
                        show = true;
                        key.SetValue("TrayIntroduced", 1, Microsoft.Win32.RegistryValueKind.DWord);
                    }
                }
            }
            catch (Exception) { }
            bool created;
            using (Mutex single = new Mutex(true, @"Local\DefendNetTray", out created))
            using (EventWaitHandle showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\DefendNetTrayShow"))
            {
                if (!created)
                {
                    showSignal.Set(); // already running: just open its window
                    return 0;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                TrayContext context = new TrayContext(show);
                SynchronizationContext ui = SynchronizationContext.Current;
                Thread listener = new Thread(delegate()
                {
                    while (true)
                    {
                        showSignal.WaitOne();
                        if (ui != null) ui.Post(delegate { context.ShowWindow(); }, null);
                    }
                });
                listener.IsBackground = true;
                listener.Start();
                Application.Run(context);
                return 0;
            }
        }
    }
}
