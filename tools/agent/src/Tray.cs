// DefendNet laptop app: what the laptop user sees.
//
// A tray icon plus a window styled like the DefendNet website: black,
// collapsible icon sidebar, white (or dark) cards, IBM Plex Sans, colour only
// for status and charts. Pages: Status, Activity, Report a problem,
// My reports, About. Follows the Windows light/dark setting.
//
// It talks to the agent service over the local pipe \\.\pipe\DefendNetAgent
// and never sees the telemetry key.
//
//   DefendNetTray.exe          start in the tray (run at sign-in)
//   DefendNetTray.exe --show   start and open the window
//
// Compiled together with Agent.cs (Json, StatusPipe.PipeName), with the IBM
// Plex Sans TTF files embedded as resources. C# 5 only.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using DefendNet.Agent;
using Microsoft.Win32;

namespace DefendNet.Tray
{
    public enum Health { Unknown, Protected, Degraded, Offline, Quarantined, AgentStopped }

    // ------------------------------------------------------------------ theme

    /// <summary>The website's design tokens (web/src/styles.css), light and dark.</summary>
    public class Palette
    {
        public bool Dark;
        public Color Bg, Card, Fg, MutedFg, Muted, Border, Nav, NavFg, NavMuted, NavActive, NavAccent;
        public Color C1, C2, C3, C4, Primary, PrimaryFg, PrimaryHover;

        static Color Hex(string h) { return ColorTranslator.FromHtml(h); }

        public static Palette Light()
        {
            Palette p = new Palette();
            p.Bg = Hex("#fafafa"); p.Card = Hex("#ffffff"); p.Fg = Hex("#0a0a0a"); p.MutedFg = Hex("#525252");
            p.Muted = Hex("#f0f0f0"); p.Border = Hex("#e5e5e5");
            p.Nav = Hex("#0a0a0a"); p.NavFg = Hex("#a3a3a3"); p.NavMuted = Hex("#737373"); p.NavActive = Hex("#262626"); p.NavAccent = Color.White;
            p.C1 = Hex("#4f46e5"); p.C2 = Hex("#e11d48"); p.C3 = Hex("#0d9488"); p.C4 = Hex("#d97706");
            p.Primary = Hex("#0a0a0a"); p.PrimaryFg = Color.White; p.PrimaryHover = Hex("#262626");
            return p;
        }

        public static Palette DarkTheme()
        {
            Palette p = new Palette();
            p.Dark = true;
            p.Bg = Hex("#0a0a0a"); p.Card = Hex("#141414"); p.Fg = Hex("#fafafa"); p.MutedFg = Hex("#a3a3a3");
            p.Muted = Hex("#1f1f1f"); p.Border = Hex("#262626");
            p.Nav = Hex("#000000"); p.NavFg = Hex("#a3a3a3"); p.NavMuted = Hex("#737373"); p.NavActive = Hex("#1f1f1f"); p.NavAccent = Color.White;
            p.C1 = Hex("#6f78ee"); p.C2 = Hex("#ee4d68"); p.C3 = Hex("#0f9e8e"); p.C4 = Hex("#d98a0a");
            p.Primary = Hex("#fafafa"); p.PrimaryFg = Hex("#0a0a0a"); p.PrimaryHover = Hex("#e5e5e5");
            return p;
        }
    }

    public static class Theme
    {
        public static Palette P = Palette.Light();
        public static float Scale = 1f;
        public static event EventHandler Changed;

        public static int Px(float v) { return (int)Math.Round(v * Scale); }

        public static void Init()
        {
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) Scale = g.DpiX / 96f;
            Apply();
            SystemEvents.UserPreferenceChanged += delegate(object s, UserPreferenceChangedEventArgs e)
            {
                if (e.Category == UserPreferenceCategory.General || e.Category == UserPreferenceCategory.VisualStyle) Apply();
            };
        }

        static bool WindowsUsesDark()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object v = k == null ? null : k.GetValue("AppsUseLightTheme");
                    return v is int && (int)v == 0;
                }
            }
            catch (Exception) { return false; }
        }

        static void Apply()
        {
            bool dark = WindowsUsesDark();
            if (dark == P.Dark && Changed != null) return;
            P = dark ? Palette.DarkTheme() : Palette.Light();
            if (Changed != null) Changed(null, EventArgs.Empty);
        }

        public static Color Of(Health h)
        {
            switch (h)
            {
                case Health.Protected: return P.C3;
                case Health.Degraded:
                case Health.Offline: return P.C4;
                case Health.Quarantined:
                case Health.AgentStopped: return P.C2;
                default: return P.NavMuted;
            }
        }

        public static Color OfKind(string kind)
        {
            if (kind == "alert") return P.C2;
            if (kind == "warn") return P.C4;
            return P.C3;
        }

        public static Color Fade(Color c, int alpha) { return Color.FromArgb(alpha, c); }

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        static extern int SetWindowTheme(IntPtr hwnd, string app, string idList);

        /// <summary>Dark scrollbars in dark mode (the same theme File Explorer uses).</summary>
        public static void Scrollbars(Control c)
        {
            if (!c.IsHandleCreated) return;
            try { SetWindowTheme(c.Handle, P.Dark ? "DarkMode_Explorer" : "Explorer", null); } catch (Exception) { }
        }

        /// <summary>Dark title bar on Windows 10 2004+ / 11 when the theme is dark.</summary>
        public static void TitleBar(Form f)
        {
            if (!f.IsHandleCreated) return;
            int on = P.Dark ? 1 : 0;
            try { DwmSetWindowAttribute(f.Handle, 20, ref on, 4); } catch (Exception) { }
        }
    }

    /// <summary>IBM Plex Sans (same files as the website), embedded in this exe.</summary>
    public static class Typeface
    {
        static readonly PrivateFontCollection Collection = new PrivateFontCollection();
        static readonly Dictionary<int, FontFamily> Families = new Dictionary<int, FontFamily>();
        static readonly Dictionary<string, Font> Cache = new Dictionary<string, Font>();

        [DllImport("gdi32.dll")]
        static extern IntPtr AddFontMemResourceEx(IntPtr font, uint size, IntPtr reserved, ref uint count);

        public static void Load()
        {
            foreach (int weight in new[] { 400, 500, 600 })
            {
                try
                {
                    using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("IBMPlexSans-" + weight + ".ttf"))
                    {
                        if (s == null) continue;
                        byte[] data;
                        using (MemoryStream ms = new MemoryStream()) { s.CopyTo(ms); data = ms.ToArray(); }
                        IntPtr mem = Marshal.AllocCoTaskMem(data.Length); // kept for the life of the app
                        Marshal.Copy(data, 0, mem, data.Length);
                        Collection.AddMemoryFont(mem, data.Length);
                        uint count = 0;
                        AddFontMemResourceEx(mem, (uint)data.Length, IntPtr.Zero, ref count); // for GDI (text boxes)
                    }
                }
                catch (Exception) { }
            }
            foreach (FontFamily f in Collection.Families)
            {
                if (f.Name.EndsWith("SemiBold")) Families[600] = f;
                else if (f.Name.EndsWith("Medium")) Families[500] = f;
                else if (f.Name == "IBM Plex Sans") Families[400] = f;
            }
        }

        public static Font Get(float points, int weight)
        {
            string key = points.ToString(CultureInfo.InvariantCulture) + "/" + weight;
            Font font;
            if (Cache.TryGetValue(key, out font)) return font;
            FontFamily family;
            font = Families.TryGetValue(weight, out family)
                ? new Font(family, points, FontStyle.Regular, GraphicsUnit.Point)
                : new Font("Segoe UI", points, weight >= 600 ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point);
            Cache[key] = font;
            return font;
        }
    }

    // ------------------------------------------------------------- drawing

    public static class Ui
    {
        static readonly Graphics Measurer = Graphics.FromImage(new Bitmap(1, 1));

        public static void Prep(Graphics g)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        }

        public static GraphicsPath Round(RectangleF r, float radius)
        {
            GraphicsPath p = new GraphicsPath();
            float d = Math.Min(radius * 2, Math.Min(r.Width, r.Height));
            if (d <= 0.5f) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        static StringFormat Format(bool wrap, StringAlignment h, StringAlignment v)
        {
            StringFormat f = new StringFormat(StringFormat.GenericTypographic);
            f.Alignment = h;
            f.LineAlignment = v;
            f.Trimming = StringTrimming.EllipsisCharacter;
            f.FormatFlags = (wrap ? 0 : StringFormatFlags.NoWrap) | StringFormatFlags.MeasureTrailingSpaces;
            return f;
        }

        public static void Text(Graphics g, string text, Font font, Color color, RectangleF r)
        {
            Text(g, text, font, color, r, false, StringAlignment.Near, StringAlignment.Center);
        }

        public static void Text(Graphics g, string text, Font font, Color color, RectangleF r, bool wrap, StringAlignment h, StringAlignment v)
        {
            using (SolidBrush b = new SolidBrush(color))
            using (StringFormat f = Format(wrap, h, v))
                g.DrawString(text ?? "", font, b, r, f);
        }

        public static SizeF Measure(string text, Font font, float width)
        {
            using (StringFormat f = Format(true, StringAlignment.Near, StringAlignment.Near))
                return Measurer.MeasureString(text ?? "", font, new SizeF(width, 10000), f);
        }

        public static float Width(string text, Font font)
        {
            using (StringFormat f = Format(false, StringAlignment.Near, StringAlignment.Near))
                return Measurer.MeasureString(text ?? "", font, new SizeF(10000, 1000), f).Width;
        }

        public static void Card(Graphics g, RectangleF r, Color border)
        {
            Palette p = Theme.P;
            if (!p.Dark)
            {
                using (GraphicsPath shadow = Round(new RectangleF(r.X, r.Y + 1, r.Width, r.Height), Theme.Px(10)))
                using (SolidBrush b = new SolidBrush(Color.FromArgb(10, 0, 0, 0))) g.FillPath(b, shadow);
            }
            using (GraphicsPath path = Round(r, Theme.Px(10)))
            {
                using (SolidBrush b = new SolidBrush(p.Card)) g.FillPath(b, path);
                using (Pen pen = new Pen(border, Math.Max(1f, Theme.Scale))) g.DrawPath(pen, path);
            }
        }

        /// <summary>Blend from a to b (t = 0..1), alpha included.</summary>
        public static Color Mix(Color a, Color b, float t)
        {
            t = Math.Max(0f, Math.Min(1f, t));
            return Color.FromArgb(
                (int)Math.Round(a.A + (b.A - a.A) * t), (int)Math.Round(a.R + (b.R - a.R) * t),
                (int)Math.Round(a.G + (b.G - a.G) * t), (int)Math.Round(a.B + (b.B - a.B) * t));
        }

        public static void Dot(Graphics g, Color c, float cx, float cy, float size)
        {
            using (SolidBrush b = new SolidBrush(c)) g.FillEllipse(b, cx - size / 2, cy - size / 2, size, size);
        }

        public static void Sparkline(Graphics g, IList<int> values, RectangleF r, Color color)
        {
            if (values == null || values.Count < 2) return;
            int max = Math.Max(1, values.Max());
            PointF[] pts = new PointF[values.Count];
            for (int i = 0; i < values.Count; i++)
                pts[i] = new PointF(r.X + r.Width * i / (values.Count - 1), r.Bottom - r.Height * values[i] / max);
            using (GraphicsPath area = new GraphicsPath())
            {
                area.AddLines(pts);
                area.AddLine(pts[pts.Length - 1], new PointF(r.Right, r.Bottom));
                area.AddLine(new PointF(r.Right, r.Bottom), new PointF(r.X, r.Bottom));
                area.CloseFigure();
                using (LinearGradientBrush b = new LinearGradientBrush(new RectangleF(r.X, r.Y - 1, r.Width, r.Height + 2),
                           Color.FromArgb(60, color), Color.FromArgb(0, color), LinearGradientMode.Vertical))
                    g.FillPath(b, area);
            }
            using (Pen pen = new Pen(color, 1.6f * Theme.Scale))
            {
                pen.LineJoin = LineJoin.Round;
                g.DrawLines(pen, pts);
            }
            Dot(g, color, pts[pts.Length - 1].X, pts[pts.Length - 1].Y, 5 * Theme.Scale);
        }
    }

    /// <summary>Monochrome line icons in a 24-unit grid, after the website's lucide icons.</summary>
    public static class Glyph
    {
        public static void Draw(Graphics g, string name, RectangleF r, Color color)
        {
            GraphicsState saved = g.Save();
            g.TranslateTransform(r.X, r.Y);
            g.ScaleTransform(r.Width / 24f, r.Height / 24f);
            using (Pen pen = new Pen(color, 1.9f))
            using (SolidBrush fill = new SolidBrush(color))
            {
                pen.StartCap = pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                switch (name)
                {
                    case "shield":
                        using (GraphicsPath p = Shield()) g.DrawPath(pen, p);
                        break;
                    case "shield-check":
                        using (GraphicsPath p = Shield()) g.DrawPath(pen, p);
                        g.DrawLines(pen, new[] { new PointF(9, 12), new PointF(11, 14), new PointF(15, 10) });
                        break;
                    case "pulse":
                        g.DrawLines(pen, new[] { new PointF(22, 12), new PointF(18, 12), new PointF(15, 21), new PointF(9, 3), new PointF(6, 12), new PointF(2, 12) });
                        break;
                    case "flag":
                        g.DrawLine(pen, 4, 22, 4, 15);
                        g.DrawPolygon(pen, new[] { new PointF(4, 4), new PointF(8, 3), new PointF(12, 4.5f), new PointF(16, 5), new PointF(20, 4), new PointF(20, 15), new PointF(16, 16), new PointF(12, 15.5f), new PointF(8, 14), new PointF(4, 15) });
                        break;
                    case "list":
                        for (int i = 0; i < 3; i++)
                        {
                            g.DrawLine(pen, 9, 6 + i * 6, 21, 6 + i * 6);
                            g.FillEllipse(fill, 2.6f, 4.9f + i * 6, 2.2f, 2.2f);
                        }
                        break;
                    case "info":
                        g.DrawEllipse(pen, 2, 2, 20, 20);
                        g.DrawLine(pen, 12, 16, 12, 12);
                        g.FillEllipse(fill, 10.9f, 6.9f, 2.2f, 2.2f);
                        break;
                    case "panel":
                        using (GraphicsPath p = Ui.Round(new RectangleF(3, 3, 18, 18), 2.5f)) g.DrawPath(pen, p);
                        g.DrawLine(pen, 9, 3, 9, 21);
                        break;
                    case "refresh":
                        g.DrawArc(pen, 3, 3, 18, 18, -60, 300);
                        g.DrawLines(pen, new[] { new PointF(21, 3), new PointF(21, 8.5f), new PointF(15.5f, 8.5f) });
                        break;
                    case "send":
                        g.DrawPolygon(pen, new[] { new PointF(22, 2), new PointF(15, 22), new PointF(11, 13), new PointF(2, 9) });
                        g.DrawLine(pen, 22, 2, 11, 13);
                        break;
                    case "bolt":
                        g.DrawPolygon(pen, new[] { new PointF(13, 2), new PointF(3, 14), new PointF(12, 14), new PointF(11, 22), new PointF(21, 10), new PointF(12, 10) });
                        break;
                    case "gauge":
                        g.DrawArc(pen, 2, 4, 20, 20, 180, 180);
                        g.DrawLine(pen, 12, 14, 16.5f, 9);
                        g.DrawLine(pen, 2, 14, 22, 14);
                        break;
                    case "clock":
                        g.DrawEllipse(pen, 2, 2, 20, 20);
                        g.DrawLines(pen, new[] { new PointF(12, 6), new PointF(12, 12), new PointF(16, 14) });
                        break;
                    case "eye":
                        using (GraphicsPath p = new GraphicsPath())
                        {
                            p.AddBezier(2, 12, 5, 5, 19, 5, 22, 12);
                            p.AddBezier(22, 12, 19, 19, 5, 19, 2, 12);
                            g.DrawPath(pen, p);
                        }
                        g.DrawEllipse(pen, 9, 9, 6, 6);
                        break;
                    case "laptop":
                        using (GraphicsPath p = Ui.Round(new RectangleF(4, 4, 16, 11), 1.5f)) g.DrawPath(pen, p);
                        g.DrawLine(pen, 2, 19, 22, 19);
                        break;
                    case "mail":
                        using (GraphicsPath p = Ui.Round(new RectangleF(2, 4, 20, 16), 2)) g.DrawPath(pen, p);
                        g.DrawLines(pen, new[] { new PointF(22, 7), new PointF(12, 13), new PointF(2, 7) });
                        break;
                    case "alert":
                        g.DrawPolygon(pen, new[] { new PointF(12, 3), new PointF(22, 20), new PointF(2, 20) });
                        g.DrawLine(pen, 12, 9, 12, 13.5f);
                        g.FillEllipse(fill, 10.9f, 15.9f, 2.2f, 2.2f);
                        break;
                    case "pin":
                        using (GraphicsPath p = new GraphicsPath())
                        {
                            p.AddBezier(12, 22, 12, 22, 4, 15, 4, 10);
                            p.AddBezier(4, 10, 4, 5.5f, 7.6f, 2, 12, 2);
                            p.AddBezier(12, 2, 16.4f, 2, 20, 5.5f, 20, 10);
                            p.AddBezier(20, 10, 20, 15, 12, 22, 12, 22);
                            g.DrawPath(pen, p);
                        }
                        g.DrawEllipse(pen, 9, 7, 6, 6);
                        break;
                    case "message":
                        g.DrawPolygon(pen, new[] { new PointF(3, 4), new PointF(21, 4), new PointF(21, 16), new PointF(11, 16), new PointF(6, 20), new PointF(6, 16), new PointF(3, 16) });
                        break;
                    case "check":
                        g.DrawLines(pen, new[] { new PointF(20, 6), new PointF(9, 17), new PointF(4, 12) });
                        break;
                    case "arrow-right":
                        g.DrawLine(pen, 5, 12, 19, 12);
                        g.DrawLines(pen, new[] { new PointF(13, 6), new PointF(19, 12), new PointF(13, 18) });
                        break;
                    case "server":
                        using (GraphicsPath p = Ui.Round(new RectangleF(2, 2, 20, 8), 2)) g.DrawPath(pen, p);
                        using (GraphicsPath p = Ui.Round(new RectangleF(2, 14, 20, 8), 2)) g.DrawPath(pen, p);
                        g.FillEllipse(fill, 5, 5, 2, 2);
                        g.FillEllipse(fill, 5, 17, 2, 2);
                        break;
                }
            }
            g.Restore(saved);
        }

        static GraphicsPath Shield()
        {
            GraphicsPath p = new GraphicsPath();
            p.AddLine(12, 2, 20, 5);
            p.AddLine(20, 5, 20, 12);
            p.AddBezier(20, 12, 20, 18, 12, 22, 12, 22);
            p.AddBezier(12, 22, 12, 22, 4, 18, 4, 12);
            p.AddLine(4, 12, 4, 5);
            p.CloseFigure();
            return p;
        }
    }

    public static class Icons
    {
        /// <summary>Shield with a status dot, for the tray and the window.</summary>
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
                        using (SolidBrush b = new SolidBrush(Color.FromArgb(10, 10, 10))) g.FillPath(b, p);
                        using (Pen pen = new Pen(Color.White, Math.Max(1f, s / 16f))) g.DrawPath(pen, p);
                    }
                    float d = s * 0.46f;
                    RectangleF dot = new RectangleF(s - d - 0.5f, s - d - 0.5f, d, d);
                    using (SolidBrush b = new SolidBrush(Palette.Light().C3))
                    {
                        Color c = h == Health.Protected ? Palette.Light().C3
                            : h == Health.Offline || h == Health.Degraded ? Palette.Light().C4
                            : h == Health.Quarantined || h == Health.AgentStopped ? Palette.Light().C2
                            : Color.FromArgb(160, 160, 160);
                        b.Color = c;
                        g.FillEllipse(b, dot);
                    }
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

    // ------------------------------------------------------------------ data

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
                return Json.ParseObject(reader.ReadLine());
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
                r.Title = r.Health == Health.Unknown ? "Connecting" : "Not connected to the server";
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
                           "The details have been sent to IT; see Activity.";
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
            if (s < 3600) return string.Format("{0:0} min ago", Math.Floor(s / 60));
            if (s < 86400) return string.Format("{0:0} h ago", Math.Floor(s / 3600));
            return utc.Value.ToLocalTime().ToString("d MMM, HH:mm");
        }

        public static List<int> Ints(IDictionary<string, object> d, string key)
        {
            List<int> list = new List<int>();
            object v;
            if (d != null && d.TryGetValue(key, out v) && v is IEnumerable && !(v is string))
                foreach (object o in (IEnumerable)v)
                {
                    try { list.Add(Convert.ToInt32(o)); } catch (Exception) { }
                }
            return list;
        }

        public static List<Dictionary<string, object>> Items(IDictionary<string, object> d, string key)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            object v;
            if (d != null && d.TryGetValue(key, out v) && v is IEnumerable && !(v is string))
                foreach (object o in (IEnumerable)v)
                    if (o is Dictionary<string, object>) list.Add((Dictionary<string, object>)o);
            return list;
        }
    }

    public class Category
    {
        public string Key, Title, Hint, Glyph;

        public static readonly Category[] All =
        {
            new Category { Key = "phishing", Title = "Suspicious email or link", Hint = "A message asking for passwords, payment, or to open a file", Glyph = "mail" },
            new Category { Key = "suspicious_program", Title = "Unknown program or pop-up", Hint = "Something installed itself, or a warning you don't recognise", Glyph = "alert" },
            new Category { Key = "slow_or_strange", Title = "Laptop acting strangely", Hint = "Very slow, fans racing, settings changing by themselves", Glyph = "pulse" },
            new Category { Key = "lost_device", Title = "Lost or stolen laptop", Hint = "Report it straight away so the team can protect your account", Glyph = "pin" },
            new Category { Key = "other", Title = "Something else", Hint = "Anything that doesn't feel right", Glyph = "message" },
        };

        public static Category Find(string key)
        {
            foreach (Category c in All) if (c.Key == key) return c;
            return All[All.Length - 1];
        }
    }

    /// <summary>Reports this user sent from this laptop, kept in their own profile.</summary>
    public static class ReportStore
    {
        static string FilePath
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DefendNet", "reports.json");
            }
        }

        public static List<Dictionary<string, object>> Load()
        {
            try
            {
                if (File.Exists(FilePath)) return Reading.Items(Json.ParseObject(File.ReadAllText(FilePath, Encoding.UTF8)), "reports");
            }
            catch (Exception) { }
            return new List<Dictionary<string, object>>();
        }

        public static void Add(string category, string text)
        {
            List<Dictionary<string, object>> all = Load();
            Dictionary<string, object> item = new Dictionary<string, object>();
            item["time"] = DateTime.UtcNow.ToString("o");
            item["category"] = category;
            item["text"] = text;
            all.Insert(0, item);
            if (all.Count > 100) all.RemoveRange(100, all.Count - 100);
            Dictionary<string, object> doc = new Dictionary<string, object>();
            doc["reports"] = all;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                File.WriteAllText(FilePath, Json.Serialize(doc), new UTF8Encoding(false));
            }
            catch (Exception) { }
        }
    }

    // ---------------------------------------------------------------- motion

    /// <summary>One clock for every animation in the app. Animations are timed by the
    /// clock, not by frames, so a slow frame never makes one drag; they ease out like
    /// the website's. While anything moves, Windows' timer runs at 1 ms (otherwise
    /// ticks are ~16 ms apart and uneven); it goes back to normal when all stop.
    /// Turned off when Windows' "Show animations" setting is off.</summary>
    public static class Motion
    {
        class Job
        {
            public object Key;
            public double Ms;
            public Stopwatch Clock;
            public Action<float> Step;
            public Action Done;
            public Func<float, float> Ease;
        }

        static readonly List<Job> Jobs = new List<Job>();
        static readonly System.Windows.Forms.Timer Clock = new System.Windows.Forms.Timer();
        static bool fastTimer;

        [DllImport("winmm.dll")] static extern int timeBeginPeriod(int ms);
        [DllImport("winmm.dll")] static extern int timeEndPeriod(int ms);
        [DllImport("user32.dll")] static extern bool SystemParametersInfo(int action, int param, ref bool value, int ini);

        static Motion()
        {
            Clock.Interval = 10;
            Clock.Tick += delegate { Tick(); };
        }

        public static float EaseOut(float t) { float u = 1 - t; return 1 - u * u * u; }
        public static float Linear(float t) { return t; }

        /// <summary>False when the user turned animations off in Windows settings.</summary>
        public static bool Enabled
        {
            get
            {
                bool on = true;
                try { SystemParametersInfo(0x1042 /* SPI_GETCLIENTAREAANIMATION */, 0, ref on, 0); } catch (Exception) { }
                return on;
            }
        }

        /// <summary>Animate over ms milliseconds, calling step with 0..1 (eased). A new
        /// animation with the same key replaces the running one, which then never
        /// calls its done.</summary>
        public static void Run(object key, int ms, Action<float> step, Action done = null, Func<float, float> ease = null)
        {
            Jobs.RemoveAll(j => Equals(j.Key, key));
            if (ms <= 0 || !Enabled)
            {
                Safe(step, 1f);
                if (done != null) done();
                return;
            }
            Job job = new Job { Key = key, Ms = ms, Clock = Stopwatch.StartNew(), Step = step, Done = done, Ease = ease ?? EaseOut };
            Jobs.Add(job);
            if (!Clock.Enabled)
            {
                if (!fastTimer) { try { timeBeginPeriod(1); fastTimer = true; } catch (Exception) { } }
                Clock.Start();
            }
        }

        public static void Stop(object key) { Jobs.RemoveAll(j => Equals(j.Key, key)); }

        static void Tick()
        {
            foreach (Job job in Jobs.ToArray())
            {
                float t = (float)Math.Min(1.0, job.Clock.Elapsed.TotalMilliseconds / job.Ms);
                Safe(job.Step, job.Ease(t));
                if (t >= 1f && Jobs.Remove(job) && job.Done != null)
                {
                    try { job.Done(); } catch (ObjectDisposedException) { }
                }
            }
            if (Jobs.Count == 0)
            {
                Clock.Stop();
                if (fastTimer) { try { timeEndPeriod(1); } catch (Exception) { } fastTimer = false; }
            }
        }

        static void Safe(Action<float> step, float v)
        {
            try { step(v); } catch (ObjectDisposedException) { }
        }
    }

    // -------------------------------------------------------------- controls

    /// <summary>Base for custom-painted controls: double-buffered, themed.</summary>
    public class Surface : Control
    {
        string painted;

        public Surface()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint |
                     ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
        }

        protected static int Px(float v) { return Theme.Px(v); }
        protected virtual Color Underlay { get { return Theme.P.Bg; } }

        /// <summary>A summary of what this control shows. Controls whose content comes
        /// from the agent override it, so a refresh repaints only what changed.</summary>
        protected virtual string Signature { get { return ""; } }

        /// <summary>Repaint if the content changed since the last call.</summary>
        public void Sync()
        {
            string s = Signature;
            if (s == painted) return;
            painted = s;
            Invalidate();
        }

        /// <summary>0..1, eased towards 1 while the pointer is over the control.</summary>
        protected float Hot;
        protected bool TracksHover;

        protected override void OnMouseEnter(EventArgs e) { if (TracksHover) FadeHover(1f); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { if (TracksHover) FadeHover(0f); base.OnMouseLeave(e); }

        void FadeHover(float to)
        {
            float from = Hot;
            Motion.Run(Tuple.Create<object, string>(this, "hover"), to > from ? 120 : 200, v => { Hot = from + (to - from) * v; Invalidate(); });
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Ui.Prep(g);
            using (SolidBrush b = new SolidBrush(Underlay)) g.FillRectangle(b, ClientRectangle);
            Draw(g);
        }

        protected virtual void Draw(Graphics g) { }
    }

    public class PillButton : Surface
    {
        public bool Primary;
        public string Icon;
        public Color? On;
        bool spinning;
        float angle;

        public PillButton(string text, bool primary, string icon)
        {
            Text = text;
            Primary = primary;
            Icon = icon;
            Cursor = Cursors.Hand;
            Height = Px(38);
            TabStop = true;
            TracksHover = true;
        }

        /// <summary>Turns the icon continuously (used while "Checking...").</summary>
        public bool Spinning
        {
            get { return spinning; }
            set
            {
                if (spinning == value) return;
                spinning = value;
                if (value) Spin();
                else
                {
                    Motion.Stop(Tuple.Create<object, string>(this, "spin"));
                    angle = 0;
                    Invalidate();
                }
            }
        }

        void Spin()
        {
            if (!spinning) return;
            Motion.Run(Tuple.Create<object, string>(this, "spin"), 900, v => { angle = v * 360f; Invalidate(); }, Spin, Motion.Linear);
        }

        protected override Color Underlay { get { return On.HasValue ? On.Value : Theme.P.Bg; } }

        public int Preferred
        {
            get { return (int)Ui.Width(Text, Typeface.Get(9.75f, 500)) + Px(Icon == null ? 36 : 58); }
        }

        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnTextChanged(EventArgs e) { Invalidate(); base.OnTextChanged(e); }

        protected override void Draw(Graphics g)
        {
            Palette p = Theme.P;
            RectangleF r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            float hot = Enabled ? Hot : 0f;
            Color bg = Primary ? Ui.Mix(p.Primary, p.PrimaryHover, hot) : Ui.Mix(p.Card, p.Muted, hot);
            Color fg = Primary ? p.PrimaryFg : p.Fg;
            if (!Enabled) { bg = Color.FromArgb(Primary ? 120 : 255, bg); fg = Color.FromArgb(140, fg); }
            using (GraphicsPath path = Ui.Round(r, Px(8)))
            {
                using (SolidBrush b = new SolidBrush(bg)) g.FillPath(b, path);
                if (!Primary) using (Pen pen = new Pen(p.Border, Math.Max(1f, Theme.Scale))) g.DrawPath(pen, path);
            }
            Font font = Typeface.Get(9.75f, 500);
            float tw = Ui.Width(Text, font);
            float iw = Icon == null ? 0 : Px(16) + Px(8);
            float x = (Width - tw - iw) / 2;
            if (Icon != null)
            {
                RectangleF ir = new RectangleF(x, (Height - Px(16)) / 2f, Px(16), Px(16));
                if (angle != 0)
                {
                    GraphicsState saved = g.Save();
                    g.TranslateTransform(ir.X + ir.Width / 2, ir.Y + ir.Height / 2);
                    g.RotateTransform(angle);
                    Glyph.Draw(g, Icon, new RectangleF(-ir.Width / 2, -ir.Height / 2, ir.Width, ir.Height), fg);
                    g.Restore(saved);
                }
                else Glyph.Draw(g, Icon, ir, fg);
            }
            Ui.Text(g, Text, font, fg, new RectangleF(x + iw, 0, tw + 4, Height));
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space) OnClick(EventArgs.Empty);
            base.OnKeyDown(e);
        }
    }

    /// <summary>Card with a title row, like the website's panels.</summary>
    public class CardBox : Surface
    {
        public string Title, Subtitle;
        public Color? BorderColor;

        protected int HeaderHeight { get { return Title == null ? Px(16) : Px(Subtitle == null ? 50 : 66); } }

        protected override void Draw(Graphics g)
        {
            Ui.Card(g, new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), BorderColor.HasValue ? BorderColor.Value : Theme.P.Border);
            if (Title != null)
            {
                Ui.Text(g, Title, Typeface.Get(11f, 600), Theme.P.Fg, new RectangleF(Px(20), Px(16), Width - Px(40), Px(22)));
                if (Subtitle != null)
                    Ui.Text(g, Subtitle, Typeface.Get(9.25f, 400), Theme.P.MutedFg, new RectangleF(Px(20), Px(38), Width - Px(40), Px(18)));
            }
            DrawBody(g, new RectangleF(Px(20), HeaderHeight, Width - Px(40), Height - HeaderHeight - Px(16)));
        }

        protected virtual void DrawBody(Graphics g, RectangleF body) { }
    }

    public class StatTile : CardBox
    {
        public string Label, Value, Sub, Icon;
        public List<int> Series;
        public Color SeriesColor;

        protected override string Signature
        {
            get { return Label + "|" + Value + "|" + Sub + "|" + SeriesColor.ToArgb() + "|" + (Series == null ? "" : string.Join(",", Series)); }
        }

        protected override void Draw(Graphics g)
        {
            Palette p = Theme.P;
            Ui.Card(g, new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), p.Border);
            int pad = Px(18);
            RectangleF iconBox = new RectangleF(pad, pad, Px(30), Px(30));
            using (GraphicsPath path = Ui.Round(iconBox, Px(7)))
            using (SolidBrush b = new SolidBrush(p.Muted)) g.FillPath(b, path);
            Glyph.Draw(g, Icon, new RectangleF(iconBox.X + Px(7), iconBox.Y + Px(7), Px(16), Px(16)), p.Fg);
            Ui.Text(g, Label, Typeface.Get(9.25f, 500), p.MutedFg, new RectangleF(iconBox.Right + Px(10), pad, Width - iconBox.Right - Px(10) - pad, Px(30)));
            Ui.Text(g, Value, Typeface.Get(20f, 600), p.Fg, new RectangleF(pad, Px(58), Width - pad * 2, Px(34)));
            bool spark = Series != null && Series.Count > 1;
            Font subFont = Typeface.Get(8.75f, 400);
            float sparkX = Width * 0.56f;
            // When the caption and the sparkline would touch, the caption gives way.
            if (!spark || pad + Ui.Width(Sub, subFont) + Px(8) <= sparkX)
                Ui.Text(g, Sub, subFont, p.MutedFg, new RectangleF(pad, Px(94), (spark ? sparkX : Width) - pad, Px(20)));
            if (spark)
                Ui.Sparkline(g, Series, new RectangleF(sparkX, Px(84), Width - sparkX - pad, Px(28)), SeriesColor);
        }
    }

    /// <summary>The big status card at the top of the Status page.</summary>
    public class HeroCard : Surface
    {
        public Reading Reading;
        public readonly PillButton Check = new PillButton("Check connection", true, "refresh");
        public readonly PillButton Report = new PillButton("Report a problem", false, "flag");

        public HeroCard()
        {
            Controls.Add(Check);
            Controls.Add(Report);
        }

        // Buttons move under the text when the title would not fit beside them.
        protected override string Signature
        {
            get { return Reading == null ? "" : Reading.Health + "|" + Reading.Title + "|" + Reading.Detail + "|" + ReasonLine; }
        }

        bool Stacked
        {
            get
            {
                if (Width < Px(720)) return true;
                if (Reading == null) return false;
                float beside = Width - Px(100) - Px(24) - Px(34) - Math.Max(Check.Preferred, Px(170)) - Math.Max(Report.Preferred, Px(170));
                return Ui.Width(Reading.Title, Typeface.Get(16f, 600)) > beside;
            }
        }

        string ReasonLine
        {
            get
            {
                if (Reading == null || Reading.Health != Health.Quarantined || Reading.Data == null) return null;
                object v;
                Dictionary<string, object> c = Reading.Data.TryGetValue("last_command", out v) ? v as Dictionary<string, object> : null;
                if (c == null || Json.Str(c, "action", "") != "quarantine") return "Ask IT why this laptop was quarantined.";
                string by = Json.Str(c, "requested_by", "");
                return "Reason: " + Json.Str(c, "reason", "not given") + (by.Length > 0 ? "   ·   by " + by : "") +
                       "   ·   " + Reading.Ago(Reading.Time(c, "time"));
            }
        }

        public int PreferredHeight
        {
            get
            {
                float textWidth = Stacked ? Width - Px(120) : Width - Px(120) - Px(380);
                float detail = Ui.Measure(Reading == null ? "" : Reading.Detail, Typeface.Get(10f, 400), Math.Max(100, textWidth)).Height;
                int h = Math.Max(Px(124), Px(70) + (int)(TitleHeight(textWidth) - Px(30)) + (int)detail + Px(26));
                if (Stacked) h += Px(54);
                if (ReasonLine != null) h += Px(48);
                return h;
            }
        }

        /// <summary>The title wraps onto a second line when the card is narrow.</summary>
        float TitleHeight(float textWidth)
        {
            if (Reading == null) return Px(30);
            return Math.Max(Px(30), Ui.Measure(Reading.Title, Typeface.Get(16f, 600), Math.Max(100, textWidth)).Height + Px(2));
        }

        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e);
            Check.Width = Math.Max(Check.Preferred, Px(170));
            Report.Width = Math.Max(Report.Preferred, Px(170));
            int reasonH = ReasonLine != null ? Px(48) : 0;
            if (Stacked)
            {
                int y = Height - reasonH - Px(24) - Check.Height;
                bool room = Px(100) + Check.Width + Px(10) + Report.Width <= Width - Px(24);
                Check.Location = new Point(room ? Px(100) : Px(28), y);
                Report.Location = new Point(Check.Right + Px(10), y);
            }
            else
            {
                int y = (Height - reasonH - Check.Height) / 2;
                Report.Location = new Point(Width - Px(24) - Report.Width, y);
                Check.Location = new Point(Report.Left - Px(10) - Check.Width, y);
            }
            Check.On = Report.On = Theme.P.Card;
        }

        protected override void Draw(Graphics g)
        {
            Palette p = Theme.P;
            Health h = Reading == null ? Health.Unknown : Reading.Health;
            bool alert = h == Health.Quarantined;
            Ui.Card(g, new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), alert ? p.C2 : p.Border);
            if (Reading == null) return;
            Color c = Theme.Of(h);
            float badge = Px(52);
            RectangleF b = new RectangleF(Px(28), Px(26), badge, badge);
            using (SolidBrush ring = new SolidBrush(Color.FromArgb(p.Dark ? 60 : 36, c))) g.FillEllipse(ring, b.X - Px(6), b.Y - Px(6), badge + Px(12), badge + Px(12));
            using (SolidBrush fill = new SolidBrush(c)) g.FillEllipse(fill, b);
            string glyph = h == Health.Protected ? "check" : h == Health.Quarantined || h == Health.AgentStopped ? "shield" : h == Health.Unknown ? "clock" : "alert";
            Glyph.Draw(g, glyph, new RectangleF(b.X + Px(14), b.Y + Px(14), Px(24), Px(24)), Color.White);

            float x = Px(100);
            float textWidth = Stacked ? Width - x - Px(24) : Check.Left - x - Px(24);
            float titleH = TitleHeight(textWidth);
            Ui.Text(g, Reading.Title, Typeface.Get(16f, 600), alert ? p.C2 : p.Fg, new RectangleF(x, Px(26), textWidth, titleH),
                titleH > Px(30), StringAlignment.Near, titleH > Px(30) ? StringAlignment.Near : StringAlignment.Center);
            float detailH = Ui.Measure(Reading.Detail, Typeface.Get(10f, 400), textWidth).Height + Px(4);
            Ui.Text(g, Reading.Detail, Typeface.Get(10f, 400), p.MutedFg, new RectangleF(x, Px(30) + titleH, textWidth, detailH), true, StringAlignment.Near, StringAlignment.Near);

            string reason = ReasonLine;
            if (reason != null)
            {
                RectangleF band = new RectangleF(1.5f, Height - Px(48), Width - 3.5f, Px(46));
                using (SolidBrush tint = new SolidBrush(Color.FromArgb(p.Dark ? 40 : 18, p.C2))) g.FillRectangle(tint, band);
                Glyph.Draw(g, "info", new RectangleF(Px(28), band.Y + Px(14), Px(18), Px(18)), p.C2);
                Ui.Text(g, reason, Typeface.Get(9.5f, 500), p.Fg, new RectangleF(Px(56), band.Y, Width - Px(80), band.Height));
            }
        }
    }

    /// <summary>Vertical timeline of activity, optionally grouped by day.</summary>
    public class Timeline : CardBox
    {
        public List<Dictionary<string, object>> Items = new List<Dictionary<string, object>>();
        public int Max = 100;
        public bool Grouped;
        public string LinkText;
        public event EventHandler LinkClicked;

        public Timeline() { Cursor = Cursors.Default; }

        IEnumerable<Dictionary<string, object>> Shown { get { return Items.Take(Max); } }

        // What the card shows, including "3 min ago" texts, so it repaints when those tick over.
        protected override string Signature
        {
            get
            {
                StringBuilder s = new StringBuilder();
                foreach (Dictionary<string, object> item in Shown)
                {
                    DateTime? t = Reading.Time(item, "time");
                    s.Append(Json.Str(item, "kind", "")).Append('|').Append(Json.Str(item, "text", "")).Append('|')
                     .Append(Reading.Ago(t)).Append('|').Append(Day(t)).Append('\n');
                }
                return s.ToString();
            }
        }

        /// <summary>The agent logs raw error text for IT; show the laptop user what it means.</summary>
        public static string Plain(string text)
        {
            if (!text.StartsWith("Problem: ", StringComparison.Ordinal)) return text;
            string m = text.Substring(9).ToLowerInvariant();
            if (m.Contains("401") || m.Contains("403") || m.Contains("unauthorized") || m.Contains("forbidden"))
                return "The server did not accept this laptop. IT has been told";
            if (m.Contains("event log") || m.Contains("sysmon") || m.Contains("defender"))
                return "Could not read some security events. IT has been told";
            if (m.Contains("firewall") || m.Contains("quarantine"))
                return "Could not change the firewall. IT has been told";
            if (m.Contains("connect") || m.Contains("remote name") || m.Contains("timed out") || m.Contains("timeout") ||
                m.Contains("unable to") || m.Contains("ssl") || m.Contains("tls") || m.Contains("(50"))
                return "Lost contact with the DefendNet server";
            return "Something went wrong. IT has been told";
        }

        static string Day(DateTime? utc)
        {
            if (!utc.HasValue) return "Earlier";
            DateTime local = utc.Value.ToLocalTime().Date;
            if (local == DateTime.Now.Date) return "Today";
            if (local == DateTime.Now.Date.AddDays(-1)) return "Yesterday";
            return local.ToString("dddd d MMMM");
        }

        public int PreferredHeight
        {
            get
            {
                int h = HeaderHeight + Px(12);
                string day = null;
                foreach (Dictionary<string, object> item in Shown)
                {
                    string d = Day(Reading.Time(item, "time"));
                    if (Grouped && d != day) { h += Px(32); day = d; }
                    h += Px(52);
                }
                return Math.Max(h, HeaderHeight + Px(70));
            }
        }

        RectangleF LinkRect
        {
            get
            {
                if (LinkText == null) return RectangleF.Empty;
                float w = Ui.Width(LinkText, Typeface.Get(9.25f, 500)) + Px(22);
                return new RectangleF(Width - Px(20) - w, Px(14), w, Px(26));
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            Cursor = LinkRect.Contains(e.Location) ? Cursors.Hand : Cursors.Default;
            base.OnMouseMove(e);
        }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            if (LinkRect.Contains(e.Location) && LinkClicked != null) LinkClicked(this, EventArgs.Empty);
            base.OnMouseClick(e);
        }

        protected override void DrawBody(Graphics g, RectangleF body)
        {
            Palette p = Theme.P;
            if (LinkText != null)
            {
                RectangleF l = LinkRect;
                Ui.Text(g, LinkText, Typeface.Get(9.25f, 500), p.Fg, new RectangleF(l.X, l.Y, l.Width - Px(18), l.Height));
                Glyph.Draw(g, "arrow-right", new RectangleF(l.Right - Px(14), l.Y + Px(6), Px(14), Px(14)), p.Fg);
            }
            List<Dictionary<string, object>> shown = Shown.ToList();
            if (shown.Count == 0)
            {
                Ui.Text(g, "No activity yet.", Typeface.Get(10f, 400), p.MutedFg, new RectangleF(body.X, body.Y, body.Width, Px(40)));
                return;
            }
            float y = body.Y;
            string day = null;
            float lineX = body.X + Px(5);
            for (int i = 0; i < shown.Count; i++)
            {
                Dictionary<string, object> item = shown[i];
                DateTime? t = Reading.Time(item, "time");
                string d = Day(t);
                if (Grouped && d != day)
                {
                    Ui.Text(g, d.ToUpperInvariant(), Typeface.Get(8.25f, 600), p.MutedFg, new RectangleF(body.X, y + Px(6), body.Width, Px(20)));
                    y += Px(32);
                    day = d;
                }
                bool last = i == shown.Count - 1 || (Grouped && Day(Reading.Time(shown[i + 1], "time")) != d);
                if (!last)
                    using (Pen line = new Pen(p.Border, Math.Max(1f, Theme.Scale * 1.5f))) g.DrawLine(line, lineX, y + Px(14), lineX, y + Px(52) + Px(8));
                Color c = Theme.OfKind(Json.Str(item, "kind", "ok"));
                using (SolidBrush halo = new SolidBrush(p.Card)) g.FillEllipse(halo, lineX - Px(7), y + Px(2), Px(14), Px(14));
                Ui.Dot(g, c, lineX, y + Px(9), Px(10));
                float tx = body.X + Px(24);
                Ui.Text(g, Plain(Json.Str(item, "text", "")), Typeface.Get(10f, 500), p.Fg, new RectangleF(tx, y, body.Right - tx, Px(20)));
                string when = t.HasValue ? Reading.Ago(t) + "  ·  " + t.Value.ToLocalTime().ToString("HH:mm") : "";
                Ui.Text(g, when, Typeface.Get(8.75f, 400), p.MutedFg, new RectangleF(tx, y + Px(21), body.Right - tx, Px(18)));
                y += Px(52);
            }
        }
    }

    /// <summary>Label / value rows, like the website's Facts.</summary>
    public class FactsCard : CardBox
    {
        public List<KeyValuePair<string, string>> Rows = new List<KeyValuePair<string, string>>();

        protected override string Signature
        {
            get { return string.Join("\n", Rows.Select(r => r.Key + "=" + r.Value)); }
        }

        public int PreferredHeight { get { return HeaderHeight + Rows.Count * Px(36) + Px(8); } }

        protected override void DrawBody(Graphics g, RectangleF body)
        {
            Palette p = Theme.P;
            float y = body.Y;
            for (int i = 0; i < Rows.Count; i++)
            {
                if (i > 0) using (Pen pen = new Pen(p.Border)) g.DrawLine(pen, body.X, y, body.Right, y);
                Ui.Text(g, Rows[i].Key, Typeface.Get(9.5f, 400), p.MutedFg, new RectangleF(body.X, y, body.Width * 0.42f, Px(36)));
                Ui.Text(g, Rows[i].Value, Typeface.Get(9.5f, 500), p.Fg, new RectangleF(body.X + body.Width * 0.42f, y, body.Width * 0.58f, Px(36)), false, StringAlignment.Far, StringAlignment.Center);
                y += Px(36);
            }
        }
    }

    /// <summary>Card with a short title and paragraphs or bullets.</summary>
    public class TextCard : CardBox
    {
        public List<string> Lines = new List<string>();
        public bool Bullets;

        public int PreferredHeight
        {
            get
            {
                float w = Width - Px(40) - (Bullets ? Px(18) : 0);
                float h = HeaderHeight;
                foreach (string line in Lines) h += Ui.Measure(line, Typeface.Get(9.75f, 400), Math.Max(50, w)).Height + Px(10);
                return (int)h + Px(10);
            }
        }

        protected override void DrawBody(Graphics g, RectangleF body)
        {
            float y = body.Y;
            float indent = Bullets ? Px(18) : 0;
            foreach (string line in Lines)
            {
                float h = Ui.Measure(line, Typeface.Get(9.75f, 400), body.Width - indent).Height;
                if (Bullets) Ui.Dot(g, Theme.P.Fg, body.X + Px(4), y + Px(9), Px(5));
                Ui.Text(g, line, Typeface.Get(9.75f, 400), Theme.P.MutedFg, new RectangleF(body.X + indent, y, body.Width - indent, h + Px(4)), true, StringAlignment.Near, StringAlignment.Near);
                y += h + Px(10);
            }
        }
    }

    /// <summary>Selectable card for a report category.</summary>
    public class OptionTile : Surface
    {
        public readonly Category Category;
        bool selected;
        public event EventHandler Picked;

        public OptionTile(Category c)
        {
            Category = c;
            Cursor = Cursors.Hand;
            Height = Px(74);
            TracksHover = true;
        }

        public bool Selected
        {
            get { return selected; }
            set { selected = value; Invalidate(); }
        }

        protected override Color Underlay { get { return Theme.P.Card; } }

        protected override void OnClick(EventArgs e)
        {
            if (Picked != null) Picked(this, EventArgs.Empty);
            base.OnClick(e);
        }

        protected override void Draw(Graphics g)
        {
            Palette p = Theme.P;
            RectangleF r = new RectangleF(1, 1, Width - 2.5f, Height - 2.5f);
            using (GraphicsPath path = Ui.Round(r, Px(8)))
            {
                using (SolidBrush b = new SolidBrush(selected ? (p.Dark ? p.Muted : Color.FromArgb(250, 250, 250)) : Ui.Mix(p.Card, p.Muted, Hot))) g.FillPath(b, path);
                using (Pen pen = new Pen(selected ? p.Fg : Ui.Mix(p.Border, p.MutedFg, Hot * 0.35f), selected ? 1.75f * Theme.Scale : Math.Max(1f, Theme.Scale))) g.DrawPath(pen, path);
            }
            Glyph.Draw(g, Category.Glyph, new RectangleF(Px(16), Px(16), Px(20), Px(20)), p.Fg);
            float x = Px(48);
            float right = Width - Px(44);
            Ui.Text(g, Category.Title, Typeface.Get(10f, 600), p.Fg, new RectangleF(x, Px(12), right - x, Px(22)));
            Ui.Text(g, Category.Hint, Typeface.Get(8.75f, 400), p.MutedFg, new RectangleF(x, Px(34), right - x, Px(34)), true, StringAlignment.Near, StringAlignment.Near);
            RectangleF radio = new RectangleF(Width - Px(32), Px(16), Px(18), Px(18));
            if (selected)
            {
                using (SolidBrush b = new SolidBrush(p.Fg)) g.FillEllipse(b, radio);
                Glyph.Draw(g, "check", new RectangleF(radio.X + Px(3), radio.Y + Px(3), Px(12), Px(12)), p.Card);
            }
            else
            {
                using (Pen pen = new Pen(p.Border, 1.5f * Theme.Scale)) g.DrawEllipse(pen, radio);
            }
        }
    }

    /// <summary>A multi-line text box in a rounded, themed frame.</summary>
    public class TextField : Surface
    {
        public readonly TextBox Box = new TextBox();
        bool focused;

        public TextField()
        {
            Box.Multiline = true;
            Box.BorderStyle = BorderStyle.None;
            Box.ScrollBars = ScrollBars.None;
            Box.MaxLength = 2000;
            Box.Font = Typeface.Get(10f, 400);
            Box.GotFocus += delegate { focused = true; Invalidate(); };
            Box.LostFocus += delegate { focused = false; Invalidate(); };
            Box.HandleCreated += delegate { Theme.Scrollbars(Box); };
            Box.TextChanged += delegate { UpdateScrollbar(); };
            Box.Resize += delegate { UpdateScrollbar(); };
            Controls.Add(Box);
            Restyle();
        }

        // A scrollbar only once the text is longer than the box.
        void UpdateScrollbar()
        {
            int width = Math.Max(10, Box.Width - SystemInformation.VerticalScrollBarWidth - Px(4));
            Size need = TextRenderer.MeasureText(Box.Text + "\nx", Box.Font, new Size(width, int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
            ScrollBars want = need.Height > Box.ClientSize.Height ? ScrollBars.Vertical : ScrollBars.None;
            if (Box.ScrollBars != want) Box.ScrollBars = want;
        }

        public void Restyle()
        {
            Box.BackColor = Theme.P.Card;
            Box.ForeColor = Theme.P.Fg;
            Theme.Scrollbars(Box);
            Invalidate();
        }

        protected override Color Underlay { get { return Theme.P.Card; } }

        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e);
            Box.SetBounds(Px(14), Px(12), Width - Px(24), Height - Px(24));
        }

        protected override void Draw(Graphics g)
        {
            using (GraphicsPath path = Ui.Round(new RectangleF(1, 1, Width - 2.5f, Height - 2.5f), Px(8)))
            {
                using (SolidBrush b = new SolidBrush(Theme.P.Card)) g.FillPath(b, path);
                using (Pen pen = new Pen(focused ? Theme.P.Fg : Theme.P.Border, focused ? 1.75f * Theme.Scale : Math.Max(1f, Theme.Scale))) g.DrawPath(pen, path);
            }
        }
    }

    /// <summary>Page title, description and the "Live from this laptop" badge.</summary>
    public class PageHeader : Surface
    {
        public string Title, Description;
        public Health Health = Health.Unknown;

        protected override string Signature { get { return Title + "|" + Description + "|" + Health; } }

        protected override void Draw(Graphics g)
        {
            Palette p = Theme.P;
            string badge = Health == Health.AgentStopped ? "Service stopped" : Health == Health.Offline ? "Offline" : "Live from this laptop";
            Font bf = Typeface.Get(8.75f, 500);
            float bw = Ui.Width(badge, bf) + Px(34);
            RectangleF br = new RectangleF(Width - bw - 1, Px(6), bw, Px(28));
            using (GraphicsPath path = Ui.Round(br, Px(14)))
            {
                using (SolidBrush b = new SolidBrush(p.Card)) g.FillPath(b, path);
                using (Pen pen = new Pen(p.Border)) g.DrawPath(pen, path);
            }
            Ui.Dot(g, Theme.Of(Health == Health.Unknown ? Health.Protected : Health), br.X + Px(15), br.Y + br.Height / 2, Px(8));
            Ui.Text(g, badge, bf, p.Fg, new RectangleF(br.X + Px(25), br.Y, br.Width - Px(28), br.Height));
            float w = br.X - Px(16);
            Ui.Text(g, Title, Typeface.Get(19f, 600), p.Fg, new RectangleF(0, 0, w, Px(36)));
            Ui.Text(g, Description, Typeface.Get(10.25f, 400), p.MutedFg, new RectangleF(0, Px(40), Width, Px(44)), true, StringAlignment.Near, StringAlignment.Near);
        }
    }

    // ----------------------------------------------------------------- pages

    public abstract class Page : Panel
    {
        protected readonly PageHeader Header = new PageHeader();
        protected Reading Last;
        public MainWindow Host;

        protected Page(string title, string description)
        {
            DoubleBuffered = true;
            AutoScroll = true;
            Header.Title = title;
            Header.Description = description;
            Controls.Add(Header);
            BackColor = Theme.P.Bg;
        }

        protected static int Px(float v) { return Theme.Px(v); }

        public virtual void Render(Reading r)
        {
            Last = r;
            Header.Health = r == null ? Health.Unknown : r.Health;
        }

        // Hidden pages (and every page while the window is closed) skip layout until
        // they are shown: laying out all five on each refresh or resize was the stutter.
        bool stale = true;

        public void Relayout()
        {
            if (Width <= 0 || !Visible) { stale = true; return; }
            stale = false;
            int pad = Px(32);
            // Width always leaves room for the scrollbar, so it appearing never pushes content sideways.
            int w = Math.Min(Width - SystemInformation.VerticalScrollBarWidth - pad * 2, Px(1100));
            int x = pad;
            int y = AutoScrollPosition.Y + Px(28);
            Header.SetBounds(x, y, w, Px(84));
            int bottom = LayoutBody(x, y + Px(96), w);
            Size min = new Size(0, bottom - AutoScrollPosition.Y + Px(32));
            if (min != AutoScrollMinSize)
            {
                AutoScrollMinSize = min;
                // Re-measure now that the controls moved, or a shrink leaves a stale horizontal bar.
                PerformLayout();
            }
        }

        /// <summary>After new data: lay out, then repaint only the cards whose content changed.</summary>
        protected void Commit()
        {
            Relayout();
            SyncAll(this);
        }

        static void SyncAll(Control parent)
        {
            foreach (Control c in parent.Controls)
            {
                Surface s = c as Surface;
                if (s != null) s.Sync();
            }
        }

        protected abstract int LayoutBody(int x, int y, int w);

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            Relayout();
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (Visible && stale)
            {
                Relayout();
                SyncAll(this);
            }
        }

        // ---- smooth wheel scrolling: each notch eases towards a target instead of jumping
        float scrollGoal;
        bool wheeling;

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            int max = Math.Max(0, DisplayRectangle.Height - ClientSize.Height);
            if (max == 0) { base.OnMouseWheel(e); return; }
            HandledMouseEventArgs handled = e as HandledMouseEventArgs;
            if (handled != null) handled.Handled = true;
            int start = -AutoScrollPosition.Y;
            if (!wheeling) scrollGoal = start;
            scrollGoal = Math.Max(0, Math.Min(max, scrollGoal - e.Delta / 120f * Px(110)));
            float goal = scrollGoal;
            wheeling = true;
            Motion.Run(Tuple.Create<object, string>(this, "scroll"), 260,
                v => AutoScrollPosition = new Point(0, (int)Math.Round(start + (goal - start) * v)),
                () => wheeling = false);
        }

        public void ScrollToTop()
        {
            Motion.Stop(Tuple.Create<object, string>(this, "scroll"));
            wheeling = false;
            AutoScrollPosition = Point.Empty;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.Scrollbars(this);
        }

        public virtual void Restyle()
        {
            BackColor = Theme.P.Bg;
            Theme.Scrollbars(this);
            foreach (Control c in Controls) c.Invalidate();
        }
    }

    public class StatusPage : Page
    {
        readonly HeroCard hero = new HeroCard();
        readonly StatTile events = new StatTile { Label = "Events sent today", Icon = "bolt", Value = "–" };
        readonly StatTile response = new StatTile { Label = "Server response", Icon = "gauge", Value = "–" };
        readonly StatTile contact = new StatTile { Label = "Last contact", Icon = "clock", Value = "–" };
        readonly StatTile detection = new StatTile { Label = "Live detection", Icon = "eye", Value = "–" };
        readonly Timeline recent = new Timeline { Title = "Recent activity", Subtitle = "What DefendNet did on this laptop", Max = 5, LinkText = "View all" };
        readonly FactsCard laptop = new FactsCard { Title = "This laptop", Subtitle = "How it appears to your security team" };

        public StatusPage() : base("Status", "Live protection status of this laptop.")
        {
            Controls.AddRange(new Control[] { hero, events, response, contact, detection, recent, laptop });
            hero.Check.Click += delegate { Host.CheckNow(); };
            hero.Report.Click += delegate { Host.Navigate("report"); };
            recent.LinkClicked += delegate { Host.Navigate("activity"); };
        }

        public void SetChecking(bool busy)
        {
            hero.Check.Enabled = !busy;
            hero.Check.Text = busy ? "Checking..." : "Check connection";
            hero.Check.Spinning = busy;
        }

        public override void Render(Reading r)
        {
            base.Render(r);
            hero.Reading = r;
            Dictionary<string, object> d = r.Data;
            bool on = d != null;
            hero.Report.Enabled = on;
            events.Value = on ? Json.Long(d, "events_today", 0).ToString("N0") : "–";
            events.Sub = "Last hour, per minute";
            events.Series = on ? Reading.Ints(d, "events_per_minute") : null;
            events.SeriesColor = Theme.P.C1;
            List<int> rtt = on ? Reading.Ints(d, "response_ms") : new List<int>();
            response.Value = rtt.Count > 0 ? rtt[rtt.Count - 1] + " ms" : "–";
            response.Sub = rtt.Count > 0 ? "Average " + (int)rtt.Average() + " ms"
                : !on ? "Service stopped" : Reading.Time(d, "last_contact").HasValue ? "Measuring" : "No contact yet";
            response.Series = rtt;
            response.SeriesColor = Theme.P.C3;
            contact.Value = on ? Reading.Ago(Reading.Time(d, "last_contact")) : "–";
            contact.Sub = on ? "Checks every " + Json.Long(d, "poll_seconds", 5) + " seconds" : "Service stopped";
            bool sysmon = on && Json.Bool(d, "sysmon_installed", false);
            detection.Value = !on ? "Off" : sysmon ? "On" : "Partial";
            detection.Sub = !on ? "Service stopped" : sysmon ? "Sysmon and Defender" : "Defender alerts only";
            recent.Items = on ? Reading.Items(d, "activity") : new List<Dictionary<string, object>>();

            laptop.Rows = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("Laptop name", on ? Json.Str(d, "endpoint_id", "–") : AgentInfo.DefaultEndpointId()),
                new KeyValuePair<string, string>("Signed in as", Environment.UserName),
                new KeyValuePair<string, string>("Server", on ? Json.Str(d, "server_url", "–").Replace("https://", "").Replace("http://", "") : "–"),
                new KeyValuePair<string, string>("Tailscale address", on ? Json.Str(d, "tailnet_ip", "Not connected") : "–"),
                new KeyValuePair<string, string>("Agent version", on ? Json.Str(d, "version", "–") : "–"),
            };
            Commit();
        }

        protected override int LayoutBody(int x, int y, int w)
        {
            hero.Width = w;
            hero.SetBounds(x, y, w, hero.PreferredHeight);
            hero.PerformLayout();
            y = hero.Bottom + Px(16);

            int gap = Px(16);
            int cols = w >= Px(860) ? 4 : 2;
            int tw = (w - gap * (cols - 1)) / cols;
            StatTile[] tiles = { events, response, contact, detection };
            for (int i = 0; i < tiles.Length; i++)
                tiles[i].SetBounds(x + (i % cols) * (tw + gap), y + (i / cols) * (Px(124) + gap), tw, Px(124));
            y += (tiles.Length / cols) * (Px(124) + gap);

            bool side = w >= Px(860);
            if (side)
            {
                int lw = (w - gap) * 3 / 5;
                recent.SetBounds(x, y, lw, recent.PreferredHeight);
                laptop.SetBounds(x + lw + gap, y, w - lw - gap, laptop.PreferredHeight);
                return Math.Max(recent.Bottom, laptop.Bottom);
            }
            recent.SetBounds(x, y, w, recent.PreferredHeight);
            laptop.SetBounds(x, recent.Bottom + gap, w, laptop.PreferredHeight);
            return laptop.Bottom;
        }
    }

    public class ActivityPage : Page
    {
        readonly Timeline all = new Timeline { Title = "All activity", Subtitle = "Since the agent last started", Grouped = true };

        public ActivityPage() : base("Activity", "Everything DefendNet did on this laptop: connections, problems, quarantine and your reports.")
        {
            Controls.Add(all);
        }

        public override void Render(Reading r)
        {
            base.Render(r);
            all.Items = r.Data == null ? new List<Dictionary<string, object>>() : Reading.Items(r.Data, "activity");
            Commit();
        }

        protected override int LayoutBody(int x, int y, int w)
        {
            all.SetBounds(x, y, w, all.PreferredHeight);
            return all.Bottom;
        }
    }

    public class ReportPage : Page
    {
        readonly CardBox kind = new CardBox { Title = "What kind of problem?", Subtitle = "Pick the closest match." };
        readonly CardBox details = new CardBox { Title = "What happened?", Subtitle = "When it started, what you saw, and anything you clicked. Don't include passwords." };
        readonly List<OptionTile> tiles = new List<OptionTile>();
        readonly TextField text = new TextField();
        readonly PillButton send = new PillButton("Send report", true, "send");
        readonly Label status = new Label();
        string chosen = "phishing";

        public ReportPage() : base("Report a problem", "Tell your security team about anything suspicious. Your report goes to the DefendNet dashboard with this laptop's name.")
        {
            foreach (Category c in Category.All)
            {
                OptionTile t = new OptionTile(c);
                t.Selected = c.Key == chosen;
                t.Picked += delegate(object s, EventArgs e) { Pick(((OptionTile)s).Category.Key); };
                tiles.Add(t);
                kind.Controls.Add(t);
            }
            details.Controls.Add(text);
            status.AutoSize = false;
            status.Font = Typeface.Get(9.5f, 500);
            status.BackColor = Color.Transparent;
            send.Click += delegate { Send(); };
            text.Box.TextChanged += delegate { details.Invalidate(); };
            Controls.AddRange(new Control[] { kind, details, send, status });
        }

        void Pick(string key)
        {
            chosen = key;
            foreach (OptionTile t in tiles) t.Selected = t.Category.Key == key;
        }

        public override void Render(Reading r)
        {
            base.Render(r);
            send.Enabled = r.Data != null && send.Text == "Send report";
        }

        public override void Restyle()
        {
            base.Restyle();
            text.Restyle();
            status.ForeColor = Theme.P.MutedFg;
        }

        void Say(string message, Color color)
        {
            status.Text = message;
            status.ForeColor = color;
        }

        void Send()
        {
            string body = text.Box.Text.Trim();
            if (body.Length < 3)
            {
                Say("Please describe what happened.", Theme.P.C2);
                text.Box.Focus();
                return;
            }
            send.Enabled = false;
            send.Text = "Sending...";
            Say("", Theme.P.MutedFg);
            string category = chosen;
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
                    send.Text = "Send report";
                    send.Enabled = true;
                    if (error != null)
                    {
                        Say(error, Theme.P.C2);
                        return;
                    }
                    ReportStore.Add(category, body);
                    text.Box.Text = "";
                    Say("", Theme.P.MutedFg);
                    Host.ReportSent();
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        protected override int LayoutBody(int x, int y, int w)
        {
            int gap = Px(12);
            int cols = w >= Px(760) ? 2 : 1;
            int inner = w - Px(40);
            int tw = (inner - gap * (cols - 1)) / cols;
            int rows = (tiles.Count + cols - 1) / cols;
            for (int i = 0; i < tiles.Count; i++)
                tiles[i].SetBounds(Px(20) + (i % cols) * (tw + gap), Px(66) + (i / cols) * (tiles[i].Height + gap), tw, tiles[i].Height);
            kind.SetBounds(x, y, w, Px(66) + rows * (Px(74) + gap) + Px(8));
            details.SetBounds(x, kind.Bottom + Px(16), w, Px(66) + Px(150) + Px(20));
            text.SetBounds(Px(20), Px(66), w - Px(40), Px(150));
            send.Width = Math.Max(send.Preferred, Px(160));
            send.Location = new Point(x + w - send.Width, details.Bottom + Px(16));
            status.SetBounds(x, details.Bottom + Px(16), w - send.Width - Px(16), send.Height);
            status.TextAlign = ContentAlignment.MiddleLeft;
            return send.Bottom;
        }
    }

    public class ReportsPage : Page
    {
        readonly List<ReportCard> cards = new List<ReportCard>();
        readonly EmptyCard empty = new EmptyCard();

        public ReportsPage() : base("My reports", "Reports you sent to your security team from this laptop.")
        {
            empty.Action.Click += delegate { Host.Navigate("report"); };
            Controls.Add(empty);
        }

        public void Reload()
        {
            foreach (ReportCard c in cards) { Controls.Remove(c); c.Dispose(); }
            cards.Clear();
            foreach (Dictionary<string, object> r in ReportStore.Load())
            {
                ReportCard card = new ReportCard(r);
                cards.Add(card);
                Controls.Add(card);
            }
            empty.Visible = cards.Count == 0;
            Relayout();
        }

        public void Highlight()
        {
            if (cards.Count > 0) { cards[0].Fresh = true; cards[0].Invalidate(); }
        }

        protected override int LayoutBody(int x, int y, int w)
        {
            if (cards.Count == 0)
            {
                empty.SetBounds(x, y, w, Px(230));
                return empty.Bottom;
            }
            foreach (ReportCard c in cards)
            {
                c.Width = w;
                c.SetBounds(x, y, w, c.PreferredHeight);
                y = c.Bottom + Px(12);
            }
            return y;
        }

        public class ReportCard : CardBox
        {
            readonly Dictionary<string, object> report;
            public bool Fresh;

            public ReportCard(Dictionary<string, object> r) { report = r; }

            string Body { get { return Json.Str(report, "text", ""); } }

            public int PreferredHeight
            {
                get { return Px(64) + (int)Math.Min(Ui.Measure(Body, Typeface.Get(9.75f, 400), Math.Max(100, Width - Px(80))).Height, Px(80)) + Px(52); }
            }

            protected override void Draw(Graphics g)
            {
                Palette p = Theme.P;
                Ui.Card(g, new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), Fresh ? p.Fg : p.Border);
                Category c = Category.Find(Json.Str(report, "category", "other"));
                RectangleF box = new RectangleF(Px(20), Px(18), Px(32), Px(32));
                using (GraphicsPath path = Ui.Round(box, Px(8)))
                using (SolidBrush b = new SolidBrush(p.Muted)) g.FillPath(b, path);
                Glyph.Draw(g, c.Glyph, new RectangleF(box.X + Px(7), box.Y + Px(7), Px(18), Px(18)), p.Fg);
                DateTime? t = Reading.Time(report, "time");
                string when = t.HasValue ? t.Value.ToLocalTime().ToString("d MMM yyyy, HH:mm") : "";
                float ww = Ui.Width(when, Typeface.Get(9f, 400));
                Ui.Text(g, c.Title, Typeface.Get(10.5f, 600), p.Fg, new RectangleF(Px(64), Px(18), Width - Px(84) - ww, Px(32)));
                Ui.Text(g, when, Typeface.Get(9f, 400), p.MutedFg, new RectangleF(Width - Px(20) - ww, Px(18), ww + 2, Px(32)));
                float bodyH = Math.Min(Ui.Measure(Body, Typeface.Get(9.75f, 400), Width - Px(84)).Height, Px(80));
                Ui.Text(g, Body, Typeface.Get(9.75f, 400), p.MutedFg, new RectangleF(Px(64), Px(56), Width - Px(84), bodyH + Px(4)), true, StringAlignment.Near, StringAlignment.Near);
                string pill = "Sent to your security team";
                Font pf = Typeface.Get(8.5f, 500);
                RectangleF pr = new RectangleF(Px(64), Height - Px(40), Ui.Width(pill, pf) + Px(30), Px(24));
                using (GraphicsPath path = Ui.Round(pr, Px(12)))
                using (Pen pen = new Pen(p.Border)) g.DrawPath(pen, path);
                Ui.Dot(g, p.C3, pr.X + Px(12), pr.Y + pr.Height / 2, Px(7));
                Ui.Text(g, pill, pf, p.Fg, new RectangleF(pr.X + Px(21), pr.Y, pr.Width - Px(22), pr.Height));
            }
        }

        public class EmptyCard : CardBox
        {
            public readonly PillButton Action = new PillButton("Report a problem", true, "flag");

            public EmptyCard() { Controls.Add(Action); }

            protected override void OnLayout(LayoutEventArgs e)
            {
                base.OnLayout(e);
                Action.Width = Math.Max(Action.Preferred, Px(170));
                Action.Location = new Point((Width - Action.Width) / 2, Px(160));
                Action.On = Theme.P.Card;
            }

            protected override void Draw(Graphics g)
            {
                Palette p = Theme.P;
                Ui.Card(g, new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), p.Border);
                Glyph.Draw(g, "list", new RectangleF(Width / 2f - Px(14), Px(36), Px(28), Px(28)), p.MutedFg);
                Ui.Text(g, "No reports yet", Typeface.Get(12f, 600), p.Fg, new RectangleF(0, Px(76), Width, Px(26)), false, StringAlignment.Center, StringAlignment.Center);
                Ui.Text(g, "Reports you send from this laptop appear here.", Typeface.Get(9.75f, 400), p.MutedFg, new RectangleF(0, Px(106), Width, Px(24)), false, StringAlignment.Center, StringAlignment.Center);
            }
        }
    }

    public class AboutPage : Page
    {
        readonly FactsCard facts = new FactsCard { Title = "This laptop" };
        readonly TextCard does = new TextCard { Title = "What DefendNet does here", Bullets = true };
        readonly TextCard quarantine = new TextCard { Title = "If this laptop is quarantined" };
        readonly TextCard help = new TextCard { Title = "Need help?" };

        public AboutPage() : base("About", "What the DefendNet agent does on this laptop, and what it collects.")
        {
            does.Lines = new List<string>
            {
                "Checks in with your company's DefendNet server every few seconds, so the security team can see this laptop is online and protected.",
                "Forwards security events from Windows: programs started, network connections, file and registry changes (from Microsoft Sysmon) and threats found by Microsoft Defender.",
                "Records which programs run and where they connect, not the contents of your files, emails or messages, and never your passwords.",
                "Lets the security team quarantine this laptop if it is attacked.",
            };
            quarantine.Lines = new List<string>
            {
                "Connections from this laptop to other company devices are blocked so an attack cannot spread. The internet and the connection to DefendNet keep working.",
                "The status page shows the reason your security team gave. The quarantine is lifted from the dashboard; you don't need to do anything on the laptop.",
            };
            help.Lines = new List<string>
            {
                "Contact your IT or security team. Use Report a problem to send them details straight from this laptop.",
                "Closing this window keeps protection running. Hiding the tray icon does too; it comes back the next time you sign in.",
            };
            Controls.AddRange(new Control[] { facts, does, quarantine, help });
        }

        public override void Render(Reading r)
        {
            base.Render(r);
            Dictionary<string, object> d = r.Data;
            bool on = d != null;
            facts.Rows = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("Laptop name", on ? Json.Str(d, "endpoint_id", "–") : AgentInfo.DefaultEndpointId()),
                new KeyValuePair<string, string>("Signed in as", Environment.UserName),
                new KeyValuePair<string, string>("Server", on ? Json.Str(d, "server_url", "–") : "–"),
                new KeyValuePair<string, string>("Agent", on ? "DefendNet Agent " + Json.Str(d, "version", "") : "Not running"),
                new KeyValuePair<string, string>("Live detection", on && Json.Bool(d, "sysmon_installed", false) ? "Sysmon and Defender" : "Defender only"),
                new KeyValuePair<string, string>("Windows", AgentInfo.WindowsName()),
            };
            Commit();
        }

        protected override int LayoutBody(int x, int y, int w)
        {
            int gap = Px(16);
            if (w >= Px(860))
            {
                int lw = (w - gap) / 2;
                does.Width = quarantine.Width = help.Width = w - lw - gap;
                facts.SetBounds(x, y, lw, facts.PreferredHeight);
                does.SetBounds(x + lw + gap, y, w - lw - gap, does.PreferredHeight);
                quarantine.SetBounds(x, facts.Bottom + gap, lw, 0);
                quarantine.Width = lw;
                quarantine.Height = quarantine.PreferredHeight;
                help.SetBounds(x + lw + gap, does.Bottom + gap, w - lw - gap, help.PreferredHeight);
                return Math.Max(quarantine.Bottom, help.Bottom);
            }
            does.Width = quarantine.Width = help.Width = w;
            facts.SetBounds(x, y, w, facts.PreferredHeight);
            does.SetBounds(x, facts.Bottom + gap, w, does.PreferredHeight);
            quarantine.SetBounds(x, does.Bottom + gap, w, quarantine.PreferredHeight);
            help.SetBounds(x, quarantine.Bottom + gap, w, help.PreferredHeight);
            return help.Bottom;
        }
    }

    // --------------------------------------------------------------- sidebar

    /// <summary>The website's black, collapsible sidebar.</summary>
    public class NavBar : Surface
    {
        public class Item { public string Key, Label, Glyph, Group; }

        public static readonly Item[] Items =
        {
            new Item { Key = "status", Label = "Status", Glyph = "shield", Group = "Protection" },
            new Item { Key = "activity", Label = "Activity", Glyph = "pulse", Group = "Protection" },
            new Item { Key = "report", Label = "Report a problem", Glyph = "flag", Group = "Help" },
            new Item { Key = "reports", Label = "My reports", Glyph = "list", Group = "Help" },
            new Item { Key = "about", Label = "About", Glyph = "info", Group = "Help" },
        };

        public string Active = "status";
        public Health Health = Health.Unknown;
        public string HealthText = "Connecting";
        public event Action<string> Navigate;
        public event EventHandler Toggled;
        string hover;
        bool collapsed;
        readonly Dictionary<string, float> hot = new Dictionary<string, float>();

        public int Expanded { get { return Px(232); } }
        public int Narrow { get { return Px(68); } }
        public int TargetWidth { get { return collapsed ? Narrow : Expanded; } }

        public NavBar()
        {
            Width = Expanded;
        }

        /// <summary>The window animates the width (see MainWindow.ArrangeNav).</summary>
        public bool Collapsed
        {
            get { return collapsed; }
            set
            {
                if (collapsed == value) return;
                collapsed = value;
                if (Toggled != null) Toggled(this, EventArgs.Empty);
            }
        }

        float HotOf(string key)
        {
            float v;
            return key != null && hot.TryGetValue(key, out v) ? v : 0f;
        }

        void SetHover(string key)
        {
            if (key == hover) return;
            string old = hover;
            hover = key;
            Cursor = key == null ? Cursors.Default : Cursors.Hand;
            FadeItem(old, 0f);
            FadeItem(key, 1f);
        }

        void FadeItem(string key, float to)
        {
            if (key == null) return;
            float from = HotOf(key);
            Motion.Run(Tuple.Create<object, string>(this, key), to > from ? 120 : 220, v =>
            {
                hot[key] = from + (to - from) * v;
                RectangleF r;
                if (Hits().TryGetValue(key, out r)) Invalidate(Rectangle.Inflate(Rectangle.Round(r), 2, 2));
            });
        }

        protected override Color Underlay { get { return Theme.P.Nav; } }
        // Labels fade with the width while the bar collapses or expands, instead of popping.
        float LabelAlpha { get { return Math.Max(0f, Math.Min(1f, (Width - Px(130)) / (float)(Expanded - Px(130)))); } }
        bool Labels { get { return LabelAlpha > 0.02f; } }
        Color Faded(Color c) { return Color.FromArgb((int)(c.A * LabelAlpha), c); }

        Dictionary<string, RectangleF> Hits()
        {
            Dictionary<string, RectangleF> hits = new Dictionary<string, RectangleF>();
            float y = Px(76);
            string group = null;
            foreach (Item it in Items)
            {
                if (it.Group != group)
                {
                    y += group == null ? Px(8) : Px(18);
                    y += Px(24) * LabelAlpha;
                    group = it.Group;
                }
                hits[it.Key] = new RectangleF(Px(10), y, Width - Px(20), Px(40));
                y += Px(44);
            }
            hits["toggle"] = new RectangleF(Px(10), Height - Px(56), Width - Px(20), Px(40));
            return hits;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            string h = null;
            foreach (KeyValuePair<string, RectangleF> kv in Hits()) if (kv.Value.Contains(e.Location)) h = kv.Key;
            SetHover(h);
            base.OnMouseMove(e);
        }

        protected override void OnMouseLeave(EventArgs e) { SetHover(null); base.OnMouseLeave(e); }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            foreach (KeyValuePair<string, RectangleF> kv in Hits())
            {
                if (!kv.Value.Contains(e.Location)) continue;
                if (kv.Key == "toggle") Collapsed = !Collapsed;
                else if (Navigate != null) Navigate(kv.Key);
            }
            base.OnMouseClick(e);
        }

        protected override void Draw(Graphics g)
        {
            Palette p = Theme.P;
            // brand
            Glyph.Draw(g, "shield-check", new RectangleF(Px(22), Px(24), Px(24), Px(24)), p.NavAccent);
            if (Labels)
            {
                Ui.Text(g, "DefendNet", Typeface.Get(12.5f, 600), Faded(p.NavAccent), new RectangleF(Px(56), Px(18), Width - Px(60), Px(22)));
                Ui.Text(g, "Laptop agent", Typeface.Get(8.5f, 400), Faded(p.NavMuted), new RectangleF(Px(56), Px(39), Width - Px(60), Px(16)));
            }
            using (Pen line = new Pen(p.NavActive)) g.DrawLine(line, Px(14), Px(70), Width - Px(14), Px(70));

            Dictionary<string, RectangleF> hits = Hits();
            string group = null;
            foreach (Item it in Items)
            {
                RectangleF r = hits[it.Key];
                if (it.Group != group)
                {
                    if (Labels) Ui.Text(g, it.Group.ToUpperInvariant(), Typeface.Get(7.75f, 600), Faded(p.NavMuted), new RectangleF(Px(18), r.Y - Px(26), Width - Px(30), Px(20)));
                    group = it.Group;
                }
                bool active = it.Key == Active;
                float h = HotOf(it.Key);
                if (active || h > 0.01f)
                    using (GraphicsPath path = Ui.Round(r, Px(8)))
                    using (SolidBrush b = new SolidBrush(active ? p.NavActive : Color.FromArgb((int)((p.Dark ? 18 : 22) * h), 255, 255, 255))) g.FillPath(b, path);
                if (active)
                    using (SolidBrush b = new SolidBrush(p.NavAccent)) g.FillRectangle(b, r.X, r.Y + Px(10), Px(3), r.Height - Px(20));
                Color c = active ? p.NavAccent : p.NavFg;
                Glyph.Draw(g, it.Glyph, new RectangleF(r.X + Px(14), r.Y + Px(11), Px(18), Px(18)), c);
                if (Labels) Ui.Text(g, it.Label, Typeface.Get(10f, active ? 500 : 400), Faded(c), new RectangleF(r.X + Px(44), r.Y, r.Width - Px(48), r.Height));
            }

            // status chip above the toggle
            float sy = Height - Px(112);
            if (Labels)
            {
                RectangleF chip = new RectangleF(Px(14), sy, Width - Px(28), Px(44));
                using (GraphicsPath path = Ui.Round(chip, Px(8)))
                using (Pen pen = new Pen(Faded(p.NavActive))) g.DrawPath(pen, path);
                Ui.Dot(g, Theme.Of(Health), chip.X + Px(18), chip.Y + chip.Height / 2, Px(9));
                Ui.Text(g, HealthText, Typeface.Get(9f, 500), Faded(p.NavAccent), new RectangleF(chip.X + Px(32), chip.Y, chip.Width - Px(38), chip.Height));
            }
            else
            {
                Ui.Dot(g, Theme.Of(Health), Width / 2f, sy + Px(22), Px(10));
            }

            RectangleF t = hits["toggle"];
            float th = HotOf("toggle");
            if (th > 0.01f)
                using (GraphicsPath path = Ui.Round(t, Px(8)))
                using (SolidBrush b = new SolidBrush(Color.FromArgb((int)(22 * th), 255, 255, 255))) g.FillPath(b, path);
            Glyph.Draw(g, "panel", new RectangleF(t.X + Px(14), t.Y + Px(11), Px(18), Px(18)), p.NavFg);
            if (Labels) Ui.Text(g, "Collapse", Typeface.Get(9.5f, 400), Faded(p.NavFg), new RectangleF(t.X + Px(44), t.Y, t.Width - Px(48), t.Height));
        }
    }

    // ---------------------------------------------------------------- window

    /// <summary>A background-coloured veil over the page area that turns see-through
    /// while a new page slides up into place: the page fades in, as on the website.
    /// It is a layered child window, so Windows blends it over the live page; nothing
    /// is redrawn or photographed per frame.</summary>
    public class Curtain : Control
    {
        [DllImport("user32.dll")] static extern bool SetLayeredWindowAttributes(IntPtr hwnd, int key, byte alpha, int flags);

        public Curtain()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.Opaque, true);
            Visible = false;
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 0x00080000; // WS_EX_LAYERED (child windows: Windows 8 and later)
                cp.ExStyle |= 0x00000020; // WS_EX_TRANSPARENT: clicks go to the page
                return cp;
            }
        }

        void Alpha(float a)
        {
            if (IsHandleCreated) SetLayeredWindowAttributes(Handle, 0, (byte)Math.Round(Math.Max(0f, Math.Min(1f, a)) * 255), 2 /* LWA_ALPHA */);
        }

        /// <summary>Fade the page area in from the background while step moves the page.</summary>
        bool unsupported;

        public void Play(Control over, Action prepaint, Action<float> step, Action done)
        {
            if (!unsupported)
            {
                try
                {
                    Bounds = new Rectangle(Point.Empty, over.ClientSize);
                    CreateControl();
                    Alpha(1f);
                    Visible = true;
                    BringToFront();
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    // Layered child windows need a Windows 8+ manifest; without one, switch instantly.
                    unsupported = true;
                }
            }
            if (unsupported)
            {
                step(1f);
                done();
                return;
            }
            // Veil is up and opaque: draw the new page beneath it now, then start the clock.
            Update();
            step(0f);
            prepaint();
            Motion.Run(this, 240, v =>
            {
                Alpha(1f - v);
                step(v);
            }, delegate
            {
                Visible = false;
                done();
            });
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (SolidBrush b = new SolidBrush(Theme.P.Bg)) e.Graphics.FillRectangle(b, ClientRectangle);
        }
    }

    public class MainWindow : Form
    {
        readonly NavBar nav = new NavBar();
        readonly Panel host = new Panel();
        readonly Curtain curtain = new Curtain();
        readonly Dictionary<string, Page> pages = new Dictionary<string, Page>();
        readonly StatusPage status = new StatusPage();
        readonly ReportsPage reports = new ReportsPage();
        readonly Dictionary<Health, Icon> icons = new Dictionary<Health, Icon>();
        public event EventHandler CheckRequested;
        Reading last;
        string current;
        // Sidebar animation: the bar's width and the page area's left edge move together;
        // the page area takes its final width once, at the start, so the page is laid out
        // only once per toggle instead of on every frame.
        int navWidth;

        public MainWindow()
        {
            Text = "DefendNet";
            Icon = Icons.Shield(Health.Unknown, 32);
            AutoScaleMode = AutoScaleMode.None;
            Font = Typeface.Get(9.75f, 400);
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(Theme.Px(1080), Theme.Px(720));
            MinimumSize = new Size(Theme.Px(760), Theme.Px(560));
            Rectangle area = Screen.PrimaryScreen.WorkingArea;
            if (Width > area.Width || Height > area.Height) Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));

            pages["status"] = status;
            pages["activity"] = new ActivityPage();
            pages["report"] = new ReportPage();
            pages["reports"] = reports;
            pages["about"] = new AboutPage();
            foreach (Page p in pages.Values)
            {
                p.Host = this;
                p.Dock = DockStyle.Fill;
                p.Visible = false;
                host.Controls.Add(p);
            }
            host.Controls.Add(curtain);
            Controls.Add(host);
            Controls.Add(nav);
            nav.Navigate += Navigate;
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\DefendNet"))
                    if (k != null && k.GetValue("NavCollapsed") is int && (int)k.GetValue("NavCollapsed") == 1) nav.Collapsed = true;
            }
            catch (Exception) { }
            navWidth = nav.TargetWidth;
            Arrange();
            nav.Toggled += delegate { AnimateNav(); };
            nav.Toggled += delegate
            {
                try
                {
                    using (RegistryKey k = Registry.CurrentUser.CreateSubKey(@"Software\DefendNet")) k.SetValue("NavCollapsed", nav.Collapsed ? 1 : 0, RegistryValueKind.DWord);
                }
                catch (Exception) { }
            };
            Theme.Changed += delegate { if (!IsDisposed) BeginInvoke(new Action(Restyle)); };
            reports.Reload();
            Restyle();
            Navigate("status");
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.TitleBar(this);
        }

        void Restyle()
        {
            BackColor = host.BackColor = Theme.P.Bg;
            Theme.TitleBar(this);
            nav.Invalidate();
            foreach (Page p in pages.Values) p.Restyle();
            if (last != null) Render(last);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            Arrange();
        }

        /// <summary>Sidebar on the left; the page area fills the rest at its final width.</summary>
        void Arrange()
        {
            Size c = ClientSize;
            if (c.Width <= 0 || c.Height <= 0) return;
            nav.SetBounds(0, 0, navWidth, c.Height);
            host.SetBounds(navWidth, 0, Math.Max(0, c.Width - nav.TargetWidth), c.Height);
        }

        void AnimateNav()
        {
            int from = navWidth, to = nav.TargetWidth;
            // Page area takes its final width now (one layout), then slides with the bar.
            host.SetBounds(host.Left, 0, Math.Max(0, ClientSize.Width - to), ClientSize.Height);
            // Paint it at the new width before the slide starts, so that cost lands before
            // the first frame instead of as a hitch in the middle.
            if (Visible) PaintNow(host);
            Motion.Run(nav, Visible ? 260 : 0, v =>
            {
                navWidth = (int)Math.Round(from + (to - from) * v);
                nav.Width = navWidth;
                host.Left = navWidth;
                nav.Update();
                host.Update();
            });
        }

        static void PaintNow(Control c)
        {
            if (!c.Visible) return;
            c.Update();
            foreach (Control child in c.Controls) PaintNow(child);
        }

        public void Navigate(string key) { GoTo(key, null); }

        void GoTo(string key, Action prepare)
        {
            if (!pages.ContainsKey(key)) return;
            Page next = pages[key];
            bool animate = Visible && current != null && current != key && host.Width > 0 && host.Height > 0 && Motion.Enabled;
            current = key;
            nav.Active = key;
            nav.Invalidate();
            if (key == "reports") reports.Reload();
            if (prepare != null) prepare();
            // A switch started during another one's fade replaces it: put every page back in place.
            foreach (Page p in pages.Values) if (p.Dock != DockStyle.Fill) p.Dock = DockStyle.Fill;
            next.ScrollToTop();
            foreach (KeyValuePair<string, Page> kv in pages) if (kv.Value != next) kv.Value.Visible = false;
            next.Visible = true;
            next.Relayout();
            if (!animate) return;
            // The new page starts a little low under an opaque veil; the veil clears as it rises.
            int rise = Theme.Px(12);
            next.Dock = DockStyle.None;
            next.SetBounds(0, rise, host.ClientSize.Width, host.ClientSize.Height);
            curtain.Play(host, () => PaintNow(next), v => next.Top = (int)Math.Round(rise * (1 - v)), delegate { next.Dock = DockStyle.Fill; });
        }

        public void CheckNow()
        {
            if (CheckRequested != null) CheckRequested(this, EventArgs.Empty);
        }

        public void SetChecking(bool busy) { status.SetChecking(busy); }

        public void ReportSent()
        {
            GoTo("reports", reports.Highlight);
        }

        public void Render(Reading r)
        {
            last = r;
            string text = r.Health == Health.Protected ? "Protected" : r.Health == Health.Quarantined ? "Quarantined"
                : r.Health == Health.Offline ? "Offline" : r.Health == Health.Degraded ? "Needs attention"
                : r.Health == Health.AgentStopped ? "Not running" : "Connecting";
            if (nav.Health != r.Health || nav.HealthText != text || Icon == null)
            {
                Icon icon;
                if (!icons.TryGetValue(r.Health, out icon)) icons[r.Health] = icon = Icons.Shield(r.Health, 32);
                Icon = icon;
                nav.Health = r.Health;
                nav.HealthText = text;
                nav.Invalidate();
            }
            // Pages only store the data while hidden; they lay out when shown.
            foreach (Page p in pages.Values) p.Render(r);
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

    // ------------------------------------------------------------------ tray

    public class TrayContext : ApplicationContext
    {
        readonly NotifyIcon tray = new NotifyIcon();
        readonly MainWindow window = new MainWindow();
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        readonly Dictionary<Health, Icon> iconCache = new Dictionary<Health, Icon>();
        Health? announced;
        DateTime offlineSinceUtc = DateTime.MaxValue;
        int busy;

        public TrayContext(bool show)
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem open = new ToolStripMenuItem("Open DefendNet", null, delegate { ShowWindow("status"); });
            open.Font = new Font(open.Font, FontStyle.Bold);
            menu.Items.Add(open);
            menu.Items.Add("Check connection", null, delegate { ShowWindow("status"); Check(); });
            menu.Items.Add("Report a problem...", null, delegate { ShowWindow("report"); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Hide this icon", null, delegate { Quit(); });

            tray.ContextMenuStrip = menu;
            tray.Icon = IconFor(Health.Unknown);
            tray.Text = "DefendNet";
            tray.Visible = true;
            tray.MouseClick += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) ShowWindow(null); };
            tray.BalloonTipClicked += delegate { ShowWindow("status"); };

            window.CheckRequested += delegate { Check(); };
            window.Render(Reading.From(null));
            IntPtr force = window.Handle; // so BeginInvoke works while hidden

            timer.Interval = 3000;
            timer.Tick += delegate { Refresh(false); };
            timer.Start();
            Refresh(false);
            if (show) ShowWindow("status");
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

        public void ShowWindow(string page)
        {
            if (page != null) window.Navigate(page);
            window.Show();
            if (window.WindowState == FormWindowState.Minimized) window.WindowState = FormWindowState.Normal;
            window.Activate();
            Refresh(false);
        }

        void Check()
        {
            window.SetChecking(true);
            Refresh(true);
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
            if (afterCheck) window.SetChecking(false);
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
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\DefendNet"))
                {
                    if (key.GetValue("TrayIntroduced") == null)
                    {
                        show = true;
                        key.SetValue("TrayIntroduced", 1, RegistryValueKind.DWord);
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
                Typeface.Load();
                Theme.Init();
                TrayContext context = new TrayContext(show);
                SynchronizationContext ui = SynchronizationContext.Current;
                Thread listener = new Thread(delegate()
                {
                    while (true)
                    {
                        showSignal.WaitOne();
                        if (ui != null) ui.Post(delegate { context.ShowWindow(null); }, null);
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
