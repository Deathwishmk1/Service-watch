// Service Watch - the widget window: search, four views, the owner-drawn list and the detail pane.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace ServiceWatch
{
    internal sealed class Palette
    {
        public bool Dark;
        public Color Bg, Panel, Surface, Border, Text, Dim, Faint, Accent, Selected, Hover, Internet, Lan, Local, Listen, Warn, Good, Bad;

        static Color H(int rgb) { return Color.FromArgb((rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255); }

        public static Palette ForSystem()
        {
            bool light = false;
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object v = key == null ? null : key.GetValue("AppsUseLightTheme");
                    light = v is int && (int)v != 0;
                }
            }
            catch (Exception) { } // no setting: stay dark
            return light ? LightPalette() : DarkPalette();
        }

        public static Palette DarkPalette()
        {
            return new Palette
            {
                Dark = true, Bg = H(0x17191D), Panel = H(0x202328), Surface = H(0x2A2E34), Border = H(0x353A41),
                Text = H(0xE7E9EC), Dim = H(0xA2AAB4), Faint = H(0x737B85), Accent = H(0x6CB2FF),
                Selected = H(0x2C4766), Hover = H(0x292D33), Internet = H(0xF2A950), Lan = H(0x63AEFF),
                Local = H(0x95A1AD), Listen = H(0xB892F5), Warn = H(0xF2A950), Good = H(0x5FCB8F), Bad = H(0xF26B6B)
            };
        }

        public static Palette LightPalette()
        {
            return new Palette
            {
                Dark = false, Bg = H(0xEEF0F3), Panel = H(0xFFFFFF), Surface = H(0xE3E7EB), Border = H(0xD3D8DE),
                Text = H(0x1B1E22), Dim = H(0x56606B), Faint = H(0x87909A), Accent = H(0x1565D8),
                Selected = H(0xD5E5FA), Hover = H(0xF1F4F8), Internet = H(0xB86200), Lan = H(0x1565D8),
                Local = H(0x67717C), Listen = H(0x7444CC), Warn = H(0xA85A00), Good = H(0x1C8A4B), Bad = H(0xC62828)
            };
        }
    }

    /// <summary>Fonts, colours and the pixel scale shared by the window's pieces.</summary>
    internal sealed class Look
    {
        public Palette P;
        public float Scale;
        public Font Title, Sub, Badge, Ui, Small, Glyph;
        public IconCache Icons;
        public int S(int px) { return (int)Math.Round(px * Scale); }
    }

    internal sealed class IconCache
    {
        readonly Dictionary<string, Bitmap> cache = new Dictionary<string, Bitmap>(StringComparer.OrdinalIgnoreCase);
        readonly int size;
        Bitmap fallback;

        public IconCache(int size) { this.size = size; }

        public Bitmap Get(string path)
        {
            if (path == null) return Fallback();
            Bitmap b;
            if (cache.TryGetValue(path, out b)) return b;
            b = null;
            try
            {
                using (Icon icon = Icon.ExtractAssociatedIcon(path))
                    if (icon != null) using (Bitmap raw = icon.ToBitmap()) b = Resize(raw);
            }
            catch (Exception) { b = null; } // unreadable file: generic icon
            if (b == null) b = Fallback();
            cache[path] = b;
            return b;
        }

        Bitmap Fallback()
        {
            if (fallback == null) using (Bitmap raw = SystemIcons.Application.ToBitmap()) fallback = Resize(raw);
            return fallback;
        }

        Bitmap Resize(Image raw)
        {
            var b = new Bitmap(size, size);
            using (var g = Graphics.FromImage(b))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.DrawImage(raw, new Rectangle(0, 0, size, size));
            }
            return b;
        }
    }

    internal sealed class Row
    {
        public string Key, Title, Sub, Badge, IconPath, Tip;
        public Color BadgeColor;
        public bool Dim;
        public Rating Rating;

        public string Signature
        {
            get { return Title + "\u0001" + Sub + "\u0001" + Badge + "\u0001" + BadgeColor.ToArgb() + "\u0001" + Dim + "\u0001" + IconPath + "\u0001" + Rating; }
        }
    }

    /// <summary>A one-column list whose rows draw an icon, two lines of text and a coloured badge.</summary>
    internal sealed class AppList : ListView
    {
        public Look Look;
        int hot = -1;

        public AppList()
        {
            DoubleBuffered = true;
            OwnerDraw = true;
            View = View.Details;
            FullRowSelect = true;
            HeaderStyle = ColumnHeaderStyle.None;
            MultiSelect = false;
            HideSelection = false;
            BorderStyle = BorderStyle.None;
            ShowItemToolTips = true;
            Columns.Add("");
        }

        public void FitColumn()
        {
            if (Columns.Count == 0) return;
            int w = Math.Max(10, ClientSize.Width);
            if (Columns[0].Width != w) Columns[0].Width = w;
        }

        protected override void OnClientSizeChanged(EventArgs e)
        {
            base.OnClientSizeChanged(e);
            FitColumn();
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x0083 /* WM_NCCALCSIZE */ && IsHandleCreated && Native.DropHorizontalScrollbar(Handle))
                BeginInvoke(new Action(() => { if (IsHandleCreated) Native.RedrawFrame(Handle); }));
            base.WndProc(ref m);
        }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e) { e.DrawDefault = true; }

        protected override void OnDrawItem(DrawListViewItemEventArgs e) { PaintRow(e.Graphics, e.Item); }

        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            if (e.ColumnIndex == 0) PaintRow(e.Graphics, e.Item);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            ListViewItem item = GetItemAt(e.X, e.Y);
            SetHot(item == null ? -1 : item.Index);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            SetHot(-1);
        }

        void SetHot(int index)
        {
            if (index == hot) return;
            int old = hot;
            hot = index;
            if (old >= 0 && old < Items.Count) Invalidate(Items[old].Bounds);
            if (index >= 0 && index < Items.Count) Invalidate(Items[index].Bounds);
        }

        void PaintRow(Graphics g, ListViewItem item)
        {
            var row = item.Tag as Row;
            if (row == null || Look == null) return;
            Palette p = Look.P;
            Rectangle r = item.Bounds;
            r.X = 0;
            r.Width = ClientSize.Width;
            Color bg = item.Selected ? p.Selected : item.Index == hot ? p.Hover : p.Panel;
            if (row.Rating == Rating.Risk && !item.Selected) bg = Blend(bg, p.Bad, p.Dark ? 0.12f : 0.08f);
            using (var b = new SolidBrush(bg)) g.FillRectangle(b, r);

            // The trust bar: green known safe, grey unknown, red known risk.
            Color trust = Fmt.RatingColor(p, row.Rating);
            using (var b = new SolidBrush(row.Rating == Rating.Unknown ? p.Faint : trust))
                g.FillRectangle(b, new Rectangle(r.X + Look.S(3), r.Y + Look.S(7), Look.S(4), r.Height - Look.S(14)));

            int pad = Look.S(14), iconSize = Look.S(20);
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.DrawImage(Look.Icons.Get(row.IconPath), new Rectangle(r.X + pad, r.Y + (r.Height - iconSize) / 2, iconSize, iconSize));
            int x = r.X + pad + iconSize + Look.S(10);
            int right = r.Right - Look.S(10);

            if (!string.IsNullOrEmpty(row.Badge))
            {
                Size ts = TextRenderer.MeasureText(g, row.Badge, Look.Badge, Size.Empty, TextFormatFlags.NoPadding);
                int bw = ts.Width + Look.S(14), bh = ts.Height + Look.S(5);
                var br = new Rectangle(right - bw, r.Y + (r.Height - bh) / 2, bw, bh);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (GraphicsPath path = Pill(br))
                using (var fill = new SolidBrush(Blend(bg, row.BadgeColor, p.Dark ? 0.20f : 0.13f)))
                    g.FillPath(fill, path);
                g.SmoothingMode = SmoothingMode.None;
                TextRenderer.DrawText(g, row.Badge, Look.Badge, br, row.BadgeColor,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding | TextFormatFlags.SingleLine);
                right = br.Left - Look.S(8);
            }

            int half = r.Height / 2;
            var titleRect = new Rectangle(x, r.Y, Math.Max(0, right - x), half + Look.S(1));
            var subRect = new Rectangle(x, r.Y + half + Look.S(1), Math.Max(0, right - x), half - Look.S(1));
            const TextFormatFlags flags = TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;
            TextRenderer.DrawText(g, row.Title, Look.Title, titleRect, trust, bg, flags | TextFormatFlags.Bottom);
            TextRenderer.DrawText(g, row.Sub, Look.Sub, subRect, row.Dim ? p.Faint : p.Dim, bg, flags | TextFormatFlags.Top);
        }

        static GraphicsPath Pill(Rectangle r)
        {
            var path = new GraphicsPath();
            int d = r.Height;
            path.AddArc(r.X, r.Y, d, d, 90, 180);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 180);
            path.CloseFigure();
            return path;
        }

        static Color Blend(Color a, Color b, float t)
        {
            return Color.FromArgb(
                (int)(a.R + (b.R - a.R) * t), (int)(a.G + (b.G - a.G) * t), (int)(a.B + (b.B - a.B) * t));
        }
    }

    /// <summary>A RichTextBox on the newer RichEdit control, which draws Segoe UI and Unicode properly.</summary>
    internal sealed class DetailBox : RichTextBox
    {
        static bool tried, available;

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                if (!tried)
                {
                    tried = true;
                    available = Native.LoadSystemLibrary("msftedit.dll");
                }
                if (available) cp.ClassName = "RICHEDIT50W";
                return cp;
            }
        }
    }

    internal sealed class MenuRenderer : ToolStripProfessionalRenderer
    {
        readonly Palette p;

        public MenuRenderer(Palette p) : base(new MenuColors(p)) { this.p = p; }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = e.Item.Enabled ? p.Text : p.Faint;
            base.OnRenderItemText(e);
        }

        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = p.Dim;
            base.OnRenderArrow(e);
        }

        protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
        {
            Rectangle r = e.ImageRectangle;
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using (var pen = new Pen(p.Accent, Math.Max(1.5f, r.Height / 9f)))
            {
                e.Graphics.DrawLines(pen, new[]
                {
                    new PointF(r.Left + r.Width * 0.2f, r.Top + r.Height * 0.52f),
                    new PointF(r.Left + r.Width * 0.42f, r.Top + r.Height * 0.74f),
                    new PointF(r.Left + r.Width * 0.82f, r.Top + r.Height * 0.28f)
                });
            }
        }

        sealed class MenuColors : ProfessionalColorTable
        {
            readonly Palette p;
            public MenuColors(Palette p) { this.p = p; UseSystemColors = false; }
            public override Color ToolStripDropDownBackground { get { return p.Surface; } }
            public override Color ImageMarginGradientBegin { get { return p.Surface; } }
            public override Color ImageMarginGradientMiddle { get { return p.Surface; } }
            public override Color ImageMarginGradientEnd { get { return p.Surface; } }
            public override Color MenuBorder { get { return p.Border; } }
            public override Color MenuItemBorder { get { return p.Selected; } }
            public override Color MenuItemSelected { get { return p.Selected; } }
            public override Color MenuItemSelectedGradientBegin { get { return p.Selected; } }
            public override Color MenuItemSelectedGradientEnd { get { return p.Selected; } }
            public override Color MenuItemPressedGradientBegin { get { return p.Selected; } }
            public override Color MenuItemPressedGradientEnd { get { return p.Selected; } }
            public override Color SeparatorDark { get { return p.Border; } }
            public override Color SeparatorLight { get { return p.Surface; } }
            public override Color CheckBackground { get { return p.Surface; } }
            public override Color CheckSelectedBackground { get { return p.Selected; } }
            public override Color CheckPressedBackground { get { return p.Selected; } }
        }
    }

    internal sealed class MainForm : Form
    {
        readonly Settings settings;
        readonly Look look;
        readonly Palette pal;
        readonly Collector collector = new Collector();
        readonly bool isAdmin;
        readonly string screenshotPath;
        readonly bool hasGlyphs;
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        Thread worker;
        volatile bool stopping, minimized;
        volatile int interval;
        Snapshot snap;
        string view, selectedKey, lastRtf, lastDetailKey;
        bool suppressSelect, shownOnce;
        List<LinkRange> links = new List<LinkRange>();
        LinkRange menuLink;
        int snapshots;

        TextBox search;
        Button refreshButton, pinButton, moreButton;
        RadioButton netButton, servicesButton, outButton, appsButton;
        CheckBox internetButton;
        AppList list;
        DetailBox detail;
        SplitContainer split;
        Label status;
        LinkLabel adminLink, riskLink;
        readonly ToolTip tips = new ToolTip();
        ContextMenuStrip moreMenu, listMenu, detailMenu;
        ToolStripMenuItem startupItem;
        readonly List<ToolStripMenuItem> intervalItems = new List<ToolStripMenuItem>();

        public MainForm(Settings settings, string screenshotPath, string startView, string startSearch)
        {
            this.settings = settings;
            this.screenshotPath = screenshotPath;
            isAdmin = Program.IsAdmin();
            pal = Palette.ForSystem();
            hasGlyphs = Program.HasFont("Segoe MDL2 Assets");
            view = startView ?? settings.View ?? "network";
            interval = Math.Max(1, settings.Interval) * 1000;
            collector.RememberEarlier = settings.Earlier;
            collector.Names.Enabled = settings.Lookup;

            float scale;
            using (Graphics g = CreateGraphics()) scale = g.DpiX / 96f;
            look = new Look
            {
                P = pal,
                Scale = scale,
                Title = new Font("Segoe UI Semibold", 9.5f),
                Sub = new Font("Segoe UI", 8.25f),
                Badge = new Font("Segoe UI Semibold", 8f),
                Ui = new Font("Segoe UI", 9f),
                Small = new Font("Segoe UI", 8.25f),
                Glyph = new Font(hasGlyphs ? "Segoe MDL2 Assets" : "Segoe UI", hasGlyphs ? 10f : 9f)
            };
            look.Icons = new IconCache(look.S(20));

            Text = "Service Watch" + (isAdmin ? " (administrator)" : "");
            Font = look.Ui;
            AutoScaleMode = AutoScaleMode.None;
            BackColor = pal.Bg;
            ForeColor = pal.Text;
            MinimumSize = new Size(look.S(410), look.S(420));
            StartPosition = FormStartPosition.Manual;
            KeyPreview = true;
            Icon = Program.AppIcon();
            TopMost = settings.TopMost;

            BuildLayout();
            BuildMenus();
            ApplyBounds();
            if (startSearch != null) search.Text = startSearch;
            SelectView(view);
            ShowDetail(true);
        }

        // ---- layout ------------------------------------------------------------------------

        void BuildLayout()
        {
            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, BackColor = pal.Bg,
                Padding = new Padding(look.S(10), look.S(10), look.S(10), look.S(6))
            };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            // Search and buttons
            var header = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, AutoSize = true, Margin = new Padding(0, 0, 0, look.S(8)) };
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            for (int i = 0; i < 3; i++) header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            var searchBox = new Panel
            {
                Height = look.S(30), Dock = DockStyle.Fill, BackColor = pal.Surface, Margin = new Padding(0),
                Padding = new Padding(look.S(9), look.S(7), look.S(6), 0)
            };
            search = new TextBox { BorderStyle = BorderStyle.None, Dock = DockStyle.Fill, BackColor = pal.Surface, ForeColor = pal.Text, Font = look.Ui };
            searchBox.Controls.Add(search);
            searchBox.Click += delegate { search.Focus(); };
            search.TextChanged += delegate { selectedKeyFromSearch(); RebuildList(); ShowDetail(false); };
            search.HandleCreated += delegate { Native.SetCueBanner(search, "Search programs, services, sites, addresses"); };
            refreshButton = IconButton(hasGlyphs ? "" : "↻", "Refresh now (F5)");
            refreshButton.Click += delegate { wake.Set(); };
            pinButton = IconButton("", "Keep Service Watch on top of other windows");
            pinButton.Click += delegate { TopMost = !TopMost; settings.TopMost = TopMost; UpdatePin(); };
            moreButton = IconButton(hasGlyphs ? "" : "…", "More");
            moreButton.Click += delegate { moreMenu.Show(moreButton, new Point(moreButton.Width - moreMenu.PreferredSize.Width, moreButton.Height)); };
            header.Controls.Add(searchBox, 0, 0);
            header.Controls.Add(refreshButton, 1, 0);
            header.Controls.Add(pinButton, 2, 0);
            header.Controls.Add(moreButton, 3, 0);
            UpdatePin();

            // View switch and the internet filter
            var tabs = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, AutoSize = true, Margin = new Padding(0, 0, 0, look.S(8)) };
            tabs.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            tabs.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            var segments = new FlowLayoutPanel
            {
                AutoSize = true, WrapContents = false, Margin = new Padding(0), Padding = new Padding(look.S(2)),
                BackColor = pal.Surface, Anchor = AnchorStyles.Left
            };
            netButton = Segment("Network", "network");
            servicesButton = Segment("Services", "services");
            outButton = Segment("Outbound", "outbound");
            appsButton = Segment("All apps", "apps");
            segments.Controls.AddRange(new Control[] { netButton, servicesButton, outButton, appsButton });
            tips.SetToolTip(outButton, "Windows services talking to the internet: where they connect, why, and whether they look genuine");
            internetButton = new CheckBox
            {
                Appearance = Appearance.Button, Text = "Internet only", AutoSize = false, FlatStyle = FlatStyle.Flat,
                Margin = new Padding(look.S(6), 0, 0, 0), Padding = new Padding(0),
                BackColor = pal.Surface, ForeColor = pal.Dim, Cursor = Cursors.Hand, Checked = settings.InternetOnly,
                Anchor = AnchorStyles.Right | AnchorStyles.Top | AnchorStyles.Bottom, TextAlign = ContentAlignment.MiddleCenter
            };
            internetButton.Size = new Size(TextRenderer.MeasureText("Internet only", look.Ui).Width + look.S(22), look.S(30));
            internetButton.FlatAppearance.BorderSize = 0;
            internetButton.FlatAppearance.CheckedBackColor = pal.Selected;
            internetButton.FlatAppearance.MouseOverBackColor = pal.Hover;
            internetButton.FlatAppearance.MouseDownBackColor = pal.Selected;
            internetButton.ForeColor = internetButton.Checked ? pal.Internet : pal.Dim;
            internetButton.CheckedChanged += delegate
            {
                settings.InternetOnly = internetButton.Checked;
                internetButton.ForeColor = internetButton.Checked ? pal.Internet : pal.Dim;
                RebuildList();
                ShowDetail(false);
            };
            tips.SetToolTip(internetButton, "Only show programs talking to servers on the internet");
            tabs.Controls.Add(segments, 0, 0);
            tabs.Controls.Add(internetButton, 1, 0);

            // List above, detail below
            split = new SplitContainer
            {
                Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterWidth = look.S(8),
                BackColor = pal.Bg, Margin = new Padding(0), Panel1MinSize = look.S(90), Panel2MinSize = look.S(90)
            };
            split.Panel1.BackColor = pal.Panel;
            split.Panel2.BackColor = pal.Panel;
            split.Panel2.Padding = new Padding(look.S(14), look.S(12), look.S(4), look.S(4));
            list = new AppList { Dock = DockStyle.Fill, BackColor = pal.Panel, ForeColor = pal.Text, Look = look };
            list.SmallImageList = new ImageList { ImageSize = new Size(1, look.S(44)) };
            list.SelectedIndexChanged += delegate
            {
                if (suppressSelect || list.SelectedItems.Count == 0) return;
                selectedKey = ((Row)list.SelectedItems[0].Tag).Key;
                ShowDetail(true);
            };
            list.HandleCreated += delegate { Native.ThemeScrollbars(list, pal.Dark); list.FitColumn(); };
            split.Panel1.Controls.Add(list);
            detail = new DetailBox
            {
                Dock = DockStyle.Fill, BorderStyle = BorderStyle.None, ReadOnly = true, DetectUrls = false,
                ScrollBars = RichTextBoxScrollBars.Vertical, WordWrap = true, ShortcutsEnabled = true
            };
            detail.BackColor = pal.Panel;
            detail.ForeColor = pal.Text;
            detail.HandleCreated += delegate { Native.ThemeScrollbars(detail, pal.Dark); };
            split.Panel2.Controls.Add(detail);

            // Status line
            var foot = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 1, AutoSize = true, Margin = new Padding(0, look.S(6), 0, 0) };
            foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            foot.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            riskLink = new LinkLabel
            {
                AutoSize = true, LinkColor = pal.Bad, ActiveLinkColor = pal.Bad, VisitedLinkColor = pal.Bad, Visible = false,
                Font = new Font("Segoe UI Semibold", 8.25f), Anchor = AnchorStyles.Left, Margin = new Padding(0, 0, look.S(8), 0),
                LinkBehavior = LinkBehavior.HoverUnderline
            };
            riskLink.LinkClicked += delegate { search.Text = "known risk"; };
            tips.SetToolTip(riskLink, "Show only the known risks");
            foot.Controls.Add(riskLink, 0, 0);
            status = new Label { AutoSize = true, ForeColor = pal.Faint, Font = look.Small, Anchor = AnchorStyles.Left, Margin = new Padding(0), Text = "Reading connections…" };
            adminLink = new LinkLabel
            {
                AutoSize = true, Text = "Restart as admin", LinkColor = pal.Accent, ActiveLinkColor = pal.Accent, VisitedLinkColor = pal.Accent,
                Font = look.Small, Anchor = AnchorStyles.Right, Margin = new Padding(0), Visible = !isAdmin, LinkBehavior = LinkBehavior.HoverUnderline
            };
            adminLink.LinkClicked += delegate { RestartAsAdmin(); };
            tips.SetToolTip(adminLink, "Some protected Windows processes only show their file location to administrators");
            foot.Controls.Add(status, 1, 0);
            foot.Controls.Add(adminLink, 2, 0);

            root.Controls.Add(header, 0, 0);
            root.Controls.Add(tabs, 0, 1);
            root.Controls.Add(split, 0, 2);
            root.Controls.Add(foot, 0, 3);
            Controls.Add(root);
        }

        void selectedKeyFromSearch()
        {
            // Typing a search starts over with the first match.
            selectedKey = null;
        }

        Button IconButton(string glyph, string tip)
        {
            var b = new Button
            {
                Text = glyph, Font = look.Glyph, Size = new Size(look.S(34), look.S(30)), FlatStyle = FlatStyle.Flat,
                BackColor = pal.Surface, ForeColor = pal.Text, Margin = new Padding(look.S(6), 0, 0, 0),
                Cursor = Cursors.Hand, TabStop = false, UseVisualStyleBackColor = false
            };
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = pal.Hover;
            b.FlatAppearance.MouseDownBackColor = pal.Selected;
            tips.SetToolTip(b, tip);
            return b;
        }

        RadioButton Segment(string text, string tag)
        {
            var b = new RadioButton
            {
                Appearance = Appearance.Button, Text = text, Tag = tag, AutoSize = false, FlatStyle = FlatStyle.Flat,
                Margin = new Padding(0), Padding = new Padding(0),
                TextAlign = ContentAlignment.MiddleCenter, Cursor = Cursors.Hand, ForeColor = pal.Dim, BackColor = pal.Surface
            };
            b.Size = new Size(TextRenderer.MeasureText(text, look.Ui).Width + look.S(18), look.S(26));
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.CheckedBackColor = pal.Selected;
            b.FlatAppearance.MouseOverBackColor = pal.Hover;
            b.FlatAppearance.MouseDownBackColor = pal.Selected;
            b.CheckedChanged += delegate
            {
                b.ForeColor = b.Checked ? pal.Text : pal.Dim;
                if (b.Checked) SetView((string)b.Tag);
            };
            return b;
        }

        void UpdatePin()
        {
            pinButton.Text = hasGlyphs ? (TopMost ? "" : "") : (TopMost ? "▲" : "△");
            pinButton.ForeColor = TopMost ? pal.Accent : pal.Text;
            tips.SetToolTip(pinButton, TopMost ? "Stop keeping Service Watch on top" : "Keep Service Watch on top of other windows");
        }

        // ---- menus ---------------------------------------------------------------------------

        ContextMenuStrip NewMenu()
        {
            var m = new ContextMenuStrip { Renderer = new MenuRenderer(pal), BackColor = pal.Surface, ForeColor = pal.Text, Font = look.Ui, ShowImageMargin = true };
            return m;
        }

        static ToolStripMenuItem Item(ToolStrip menu, string text, EventHandler click)
        {
            var item = new ToolStripMenuItem(text);
            item.Click += click;
            menu.Items.Add(item);
            return item;
        }

        void BuildMenus()
        {
            moreMenu = NewMenu();
            Item(moreMenu, "Save report…", delegate { SaveReport(); });
            Item(moreMenu, "Copy details", delegate { CopyDetails(); });
            moreMenu.Items.Add(new ToolStripSeparator());
            var every = new ToolStripMenuItem("Update every");
            every.DropDown.Renderer = moreMenu.Renderer;
            every.DropDown.BackColor = pal.Surface;
            foreach (int seconds in new[] { 2, 5, 10 })
            {
                int s = seconds;
                var it = new ToolStripMenuItem(s + " seconds") { Checked = settings.Interval == s };
                it.Click += delegate
                {
                    settings.Interval = s;
                    interval = s * 1000;
                    foreach (var other in intervalItems) other.Checked = other == it;
                    wake.Set();
                };
                intervalItems.Add(it);
                every.DropDownItems.Add(it);
            }
            moreMenu.Items.Add(every);
            var lookup = Item(moreMenu, "Look up host names", null);
            lookup.Checked = settings.Lookup;
            lookup.Click += delegate
            {
                settings.Lookup = lookup.Checked = !lookup.Checked;
                collector.Names.Enabled = settings.Lookup;
                ShowDetail(true);
            };
            var remember = Item(moreMenu, "Remember earlier connections (30 min)", null);
            remember.Checked = settings.Earlier;
            remember.Click += delegate
            {
                settings.Earlier = remember.Checked = !remember.Checked;
                collector.RememberEarlier = settings.Earlier;
                wake.Set();
            };
            startupItem = Item(moreMenu, "Start with Windows", null);
            startupItem.Click += delegate
            {
                try { Startup.Set(!Startup.IsOn()); }
                catch (Exception ex) { MessageBox.Show(this, "Couldn't change the start-up setting: " + ex.Message, "Service Watch"); }
            };
            moreMenu.Opening += delegate { startupItem.Checked = Startup.IsOn(); };
            moreMenu.Items.Add(new ToolStripSeparator());
            var admin = Item(moreMenu, isAdmin ? "Running as administrator" : "Restart as administrator", delegate { RestartAsAdmin(); });
            admin.Enabled = !isAdmin;
            Item(moreMenu, "About Service Watch", delegate { About(); });

            listMenu = NewMenu();
            var openItem = Item(listMenu, "Open file location", delegate { OpenLocation(); });
            var propsItem = Item(listMenu, "File properties (publisher, signature)", delegate { ShowProperties(); });
            Item(listMenu, "Copy details", delegate { CopyDetails(); });
            var webItem = Item(listMenu, "Search the web", delegate { SearchWeb(); });
            listMenu.Opening += delegate
            {
                Group g = SelectedGroup();
                bool file = g != null && g.Path != null;
                openItem.Enabled = propsItem.Enabled = file;
                webItem.Enabled = g != null;
                webItem.Text = g == null ? "Search the web" : "Search the web for “" + Fmt.Clip(SearchTerm(g), 40) + "”";
            };
            list.ContextMenuStrip = listMenu;

            detailMenu = NewMenu();
            var copyAddress = Item(detailMenu, "Copy address", delegate { if (menuLink != null) SetClipboard(Where.Key(menuLink.IP)); });
            var whoItem = Item(detailMenu, "Who owns this address?", delegate
            {
                if (menuLink != null) OpenUrl("https://ipinfo.io/" + Where.Key(menuLink.IP));
            });
            var separator = new ToolStripSeparator();
            detailMenu.Items.Add(separator);
            var copySelection = Item(detailMenu, "Copy", delegate { detail.Copy(); });
            Item(detailMenu, "Copy all", delegate { CopyDetails(); });
            detail.MouseDown += (sender, e) =>
            {
                if (e.Button != MouseButtons.Right) return;
                int index = detail.GetCharIndexFromPosition(e.Location);
                Point at = detail.GetPositionFromCharIndex(index);
                bool onText = Math.Abs(at.Y - e.Y) < look.S(22);
                menuLink = onText ? links.FirstOrDefault(l => index >= l.Start && index < l.End) : null;
            };
            detailMenu.Opening += delegate
            {
                bool has = menuLink != null;
                copyAddress.Visible = separator.Visible = has;
                whoItem.Visible = has && menuLink.Scope == Where.Internet;
                if (has) whoItem.Text = "Who owns " + Where.Key(menuLink.IP) + "? (opens ipinfo.io)";
                copySelection.Enabled = detail.SelectionLength > 0;
            };
            detail.ContextMenuStrip = detailMenu;
        }

        // ---- window lifetime -------------------------------------------------------------------

        void ApplyBounds()
        {
            Rectangle work = Screen.PrimaryScreen.WorkingArea;
            var size = new Size(settings.W > 0 ? settings.W : look.S(450), settings.H > 0 ? settings.H : look.S(760));
            size.Height = Math.Min(size.Height, work.Height - look.S(24));
            var bounds = new Rectangle(new Point(settings.X, settings.Y), size);
            bool visible = settings.X != int.MinValue && Screen.AllScreens.Any(s => s.WorkingArea.IntersectsWith(bounds) &&
                Rectangle.Intersect(s.WorkingArea, bounds).Width > look.S(80));
            if (!visible) bounds.Location = new Point(work.Right - size.Width - look.S(16), work.Bottom - size.Height - look.S(16));
            Bounds = bounds;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Native.StyleTitleBar(Handle, pal.Dark, pal.Bg);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            shownOnce = true;
            double ratio = settings.Split > 0.15 && settings.Split < 0.85 ? settings.Split : 0.44;
            try { split.SplitterDistance = (int)(split.Height * ratio); }
            catch (InvalidOperationException) { } // window too small to honour it
            list.FitColumn();
            collector.Names.Start(3);
            worker = new Thread(Loop) { IsBackground = true, Name = "collector" };
            worker.Start();
            if (screenshotPath != null)
            {
                var timer = new System.Windows.Forms.Timer { Interval = 7000 };
                timer.Tick += delegate { timer.Stop(); TakeScreenshot(); };
                timer.Start();
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            bool now = WindowState == FormWindowState.Minimized;
            if (minimized && !now) wake.Set();
            minimized = now;
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            stopping = true;
            wake.Set();
            if (screenshotPath == null) SaveSettings();
            base.OnFormClosing(e);
        }

        void SaveSettings()
        {
            Rectangle b = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
            settings.X = b.X;
            settings.Y = b.Y;
            settings.W = b.Width;
            settings.H = b.Height;
            settings.View = view;
            settings.TopMost = TopMost;
            if (shownOnce && split.Height > 0) settings.Split = split.SplitterDistance / (double)split.Height;
            settings.Save();
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            switch (keyData)
            {
                case Keys.Control | Keys.F:
                    search.Focus();
                    search.SelectAll();
                    return true;
                case Keys.F5:
                    wake.Set();
                    return true;
                case Keys.Escape:
                    if (search.Text.Length > 0) { search.Text = ""; return true; }
                    break;
                case Keys.Control | Keys.D1: SelectView("network"); return true;
                case Keys.Control | Keys.D2: SelectView("services"); return true;
                case Keys.Control | Keys.D3: SelectView("outbound"); return true;
                case Keys.Control | Keys.D4: SelectView("apps"); return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        public void BringUp()
        {
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Show();
            Activate();
        }

        // ---- data ----------------------------------------------------------------------------

        void Loop()
        {
            while (!stopping)
            {
                Snapshot s = null;
                try { s = collector.Collect(); }
                catch (Exception ex) { Trace.WriteLine("Service Watch: collect failed: " + ex.GetType().Name); }
                if (stopping) return;
                if (s != null)
                {
                    try { BeginInvoke(new Action(() => Apply(s))); }
                    catch (InvalidOperationException) { return; } // the window is gone
                }
                wake.WaitOne(minimized ? Math.Max(interval, 6000) : interval);
            }
        }

        void Apply(Snapshot s)
        {
            if (IsDisposed) return;
            snap = s;
            snapshots++;
            RebuildList();
            if (!(detail.Focused && detail.SelectionLength > 0)) ShowDetail(false);
            UpdateStatus();
        }

        void UpdateStatus()
        {
            if (snap == null) return;
            int online = snap.Groups.Count(g => !g.NotRunning && g.Special != "idle" && g.Active.Count > 0);
            string text = online + " online · " + Fmt.Count(snap.Connections, "connection", "connections")
                + " · " + snap.Time.ToString("HH:mm:ss");
            if (!snap.ServicesLoaded) text += " · reading services…";
            status.Text = text;
            int risks = snap.Groups.Count(g => !g.NotRunning && Views.IsRisk(g));
            riskLink.Visible = risks > 0;
            riskLink.Text = Fmt.Count(risks, "known risk", "known risks");
        }

        void SetView(string v)
        {
            if (view == v && list.Items.Count > 0) return;
            string old = view;
            view = v;
            // Keep the same thing selected where the views overlap.
            if (snap != null && selectedKey != null)
            {
                if (ServiceKeyed(v) && !selectedKey.StartsWith("service:"))
                {
                    Group g = snap.Groups.FirstOrDefault(x => x.Key == selectedKey);
                    selectedKey = g != null && g.Services.Count > 0 ? "service:" + g.Services[0].Name : null;
                }
                else if (!ServiceKeyed(v) && selectedKey.StartsWith("service:"))
                {
                    Group g;
                    selectedKey = snap.ByService.TryGetValue(selectedKey.Substring(8), out g) ? g.Key : null;
                }
            }
            internetButton.Visible = v == "network";
            RebuildList();
            if (old != v) ShowDetail(true);
        }

        /// <summary>The views whose rows are services (their keys are "service:" + name).</summary>
        static bool ServiceKeyed(string v) { return v == "services" || v == "outbound"; }

        void SelectView(string v)
        {
            RadioButton b = v == "services" ? servicesButton : v == "outbound" ? outButton : v == "apps" ? appsButton : netButton;
            if (b.Checked) SetView((string)b.Tag); else b.Checked = true;
        }

        string Query { get { return search.Text.Trim(); } }

        List<Row> BuildRows()
        {
            var rows = new List<Row>();
            if (snap == null) return rows;
            Names names = collector.Names;
            if (view == "services")
            {
                foreach (var s in Views.Services(snap, Query))
                {
                    Group g;
                    snap.ByService.TryGetValue(s.Name, out g);
                    var r = new Row { Key = "service:" + s.Name, Title = s.DisplayName ?? s.Name, IconPath = g == null ? null : g.Path };
                    r.Sub = s.Name + " · " + (g != null ? g.Exe : "?") + " · PID " + s.Pid;
                    if (g != null && g.ActiveCount > 0) { r.Badge = g.ActiveCount.ToString(); r.BadgeColor = Fmt.ScopeColor(pal, g.Scope); }
                    else if (g != null && g.ListenPorts.Count > 0) { r.Badge = "listening"; r.BadgeColor = pal.Listen; }
                    Verdict v = g == null ? null : Safety.Rate(g);
                    r.Rating = v == null ? Rating.Unknown : v.Rating;
                    r.Tip = RatedTip(v, Fmt.Clip(Knowledge.ServicePlain(s.Name) ?? s.Description ?? s.Name, 220));
                    rows.Add(r);
                }
                return rows;
            }
            if (view == "outbound")
            {
                foreach (var o in Outbound.Build(snap, names, settings.Earlier, Query))
                {
                    ServiceInfo s = o.Service;
                    Verdict v = Safety.Rate(o.Group);
                    var r = new Row { Key = o.Key, Title = s.DisplayName ?? s.Name, IconPath = o.Group.Path, Rating = v.Rating };
                    r.Sub = s.Name + " · " + Outbound.Places(o, 3) + (o.Shared ? " · shared process" : "");
                    if (o.Problems.Count > 0) { r.Badge = "look closer"; r.BadgeColor = pal.Warn; }
                    else if (o.NowCount > 0) { r.Badge = o.NowCount.ToString(); r.BadgeColor = pal.Internet; }
                    else { r.Badge = "earlier"; r.BadgeColor = pal.Faint; }
                    r.Tip = RatedTip(v, Fmt.Clip(Outbound.Why(o), 220));
                    rows.Add(r);
                }
                return rows;
            }
            if (view == "apps")
            {
                foreach (var g in Views.Apps(snap, names, Query))
                {
                    Verdict v = Safety.Rate(g);
                    var r = new Row { Key = g.Key, Title = g.Title, IconPath = g.Path, Rating = v.Rating, Tip = RatedTip(v, Knowledge.Tip(g)) };
                    var bits = new List<string> { g.Exe };
                    if (g.Services.Count > 0 && !Collector.IsServiceHost(g.Exe)) bits.Add(Fmt.Count(g.Services.Count, "service", "services"));
                    if (g.Company != null) bits.Add(g.Company);
                    if (g.Pids.Count > 1) bits.Add(g.Pids.Count + " processes");
                    else if (g.Pids.Count == 1) bits.Add("PID " + g.Pids[0]);
                    r.Sub = string.Join(" · ", bits);
                    if (g.ActiveCount > 0) { r.Badge = g.ActiveCount.ToString(); r.BadgeColor = Fmt.ScopeColor(pal, g.Scope); }
                    rows.Add(r);
                }
                return rows;
            }
            foreach (var g in Views.Network(snap, names, settings.InternetOnly, settings.Earlier, Query))
            {
                Verdict verdict = Safety.Rate(g);
                var r = new Row { Key = g.Key, Title = g.Title, IconPath = g.Path, Dim = g.NotRunning, Rating = verdict.Rating, Tip = RatedTip(verdict, Knowledge.Tip(g)) };
                if (g.NotRunning)
                {
                    r.Badge = "ended";
                    r.BadgeColor = pal.Faint;
                    r.Sub = g.Exe + " · " + Fmt.Ago(g.LastActive, snap.Time) + " · " + Views.Places(g.Earlier, snap, names, 3);
                }
                else if (g.Active.Count > 0)
                {
                    r.Badge = g.ActiveCount.ToString();
                    r.BadgeColor = Fmt.ScopeColor(pal, g.Scope);
                    r.Sub = g.Exe + " · " + Views.Places(g.Active, snap, names, 3);
                }
                else if (g.ListenPorts.Count > 0)
                {
                    r.Badge = "listening";
                    r.BadgeColor = pal.Listen;
                    var ports = g.ListenPorts.OrderBy(x => x).Take(4).Select(x => x.ToString()).ToList();
                    r.Sub = g.Exe + " · TCP " + string.Join(", ", ports) + (g.ListenPorts.Count > 4 ? " +" + (g.ListenPorts.Count - 4) : "");
                }
                else if (g.Earlier.Count > 0)
                {
                    r.Badge = "earlier";
                    r.BadgeColor = pal.Faint;
                    r.Sub = g.Exe + " · earlier: " + Views.Places(g.Earlier, snap, names, 3);
                }
                else
                {
                    r.Badge = "UDP";
                    r.BadgeColor = pal.Faint;
                    r.Sub = g.Exe + " · " + Fmt.Count(g.Sockets.Count, "UDP socket", "UDP sockets");
                }
                rows.Add(r);
            }
            return rows;
        }

        static string RatedTip(Verdict v, string text)
        {
            return v == null ? text : Safety.Label(v.Rating) + " · " + v.Headline + "\n" + text;
        }

        void RebuildList()
        {
            List<Row> rows = BuildRows();
            bool same = rows.Count == list.Items.Count;
            for (int i = 0; same && i < rows.Count; i++)
                if (((Row)list.Items[i].Tag).Key != rows[i].Key) same = false;
            if (same)
            {
                for (int i = 0; i < rows.Count; i++)
                {
                    ListViewItem item = list.Items[i];
                    bool changed = ((Row)item.Tag).Signature != rows[i].Signature;
                    item.Tag = rows[i];
                    item.ToolTipText = rows[i].Tip;
                    if (changed) list.Invalidate(item.Bounds);
                }
            }
            else
            {
                string top = list.TopItem != null ? ((Row)list.TopItem.Tag).Key : null;
                suppressSelect = true;
                list.BeginUpdate();
                list.Items.Clear();
                list.Items.AddRange(rows.Select(r => new ListViewItem(r.Title) { Name = r.Key, Tag = r, ToolTipText = r.Tip }).ToArray());
                list.EndUpdate();
                if (top != null)
                {
                    ListViewItem t = list.Items[top];
                    if (t != null) { try { list.TopItem = t; } catch (Exception) { } } // scrolling is best effort
                }
                suppressSelect = false;
            }

            list.FitColumn(); // the vertical scroll bar may have come or gone
            if (selectedKey == null && list.Items.Count > 0) selectedKey = ((Row)list.Items[0].Tag).Key;
            ListViewItem selected = selectedKey == null ? null : list.Items[selectedKey];
            suppressSelect = true;
            if (selected != null && !selected.Selected) { selected.Selected = true; selected.Focused = true; }
            suppressSelect = false;
        }

        Group SelectedGroup()
        {
            if (snap == null || selectedKey == null) return null;
            if (selectedKey.StartsWith("service:"))
            {
                Group g;
                return snap.ByService.TryGetValue(selectedKey.Substring(8), out g) ? g : null;
            }
            return snap.Groups.FirstOrDefault(g => g.Key == selectedKey);
        }

        ServiceInfo SelectedService()
        {
            if (snap == null || selectedKey == null || !selectedKey.StartsWith("service:")) return null;
            string name = selectedKey.Substring(8);
            return snap.Services.FirstOrDefault(s => s.Name == name);
        }

        OutService SelectedOutbound()
        {
            if (snap == null || selectedKey == null || !selectedKey.StartsWith("service:")) return null;
            return Outbound.Find(snap, collector.Names, settings.Earlier, selectedKey.Substring(8));
        }

        void Write(DetailWriter w)
        {
            if (snap == null) { w.Welcome(true); return; }
            if (list.Items.Count == 0 && Query.Length > 0) { w.NoMatch(Query); return; }
            if (view == "outbound")
            {
                if (list.Items.Count == 0) { w.OutboundEmpty(settings.Earlier); return; }
                OutService o = SelectedOutbound();
                if (o != null) { w.WriteOutbound(o); return; }
            }
            if (selectedKey == null) { w.Welcome(false); return; }
            Group g = SelectedGroup();
            ServiceInfo s = SelectedService();
            if (g == null) { w.Gone(s != null ? (s.DisplayName ?? s.Name) : "Not running"); return; }
            w.Group(g, s);
        }

        void ShowDetail(bool force)
        {
            if (detail == null) return;
            var doc = new RtfDoc();
            Write(new DetailWriter(doc, snap, collector.Names, pal, isAdmin, settings.Earlier, LookupDone));
            string rtf = doc.Build();
            if (!force && rtf == lastRtf) return;
            bool sameItem = selectedKey == lastDetailKey;
            Point scroll = sameItem && detail.IsHandleCreated ? Native.GetScroll(detail) : Point.Empty;
            if (detail.IsHandleCreated) Native.SetRedraw(detail, false);
            detail.Rtf = rtf;
            if (detail.IsHandleCreated)
            {
                Native.SetScroll(detail, scroll);
                Native.SetRedraw(detail, true);
            }
            links = doc.Links;
            lastRtf = rtf;
            lastDetailKey = selectedKey;
        }

        void LookupDone()
        {
            if (IsDisposed || !IsHandleCreated) return;
            try { BeginInvoke(new Action(() => ShowDetail(false))); }
            catch (InvalidOperationException) { } // closing
        }

        // ---- actions ---------------------------------------------------------------------------

        string DetailsText(Group g, ServiceInfo s)
        {
            var doc = new TextDoc();
            var w = new DetailWriter(doc, snap, collector.Names, pal, isAdmin, settings.Earlier, null);
            OutService o = view == "outbound" ? SelectedOutbound() : null;
            if (o != null) w.WriteOutbound(o);
            else if (g == null) w.Welcome(snap == null); else w.Group(g, s);
            return doc.ToString();
        }

        void CopyDetails()
        {
            SetClipboard(DetailsText(SelectedGroup(), SelectedService()));
        }

        static void SetClipboard(string text)
        {
            try { Clipboard.SetText(text); }
            catch (Exception) { } // another program holds the clipboard: nothing to do
        }

        void OpenLocation()
        {
            Group g = SelectedGroup();
            if (g == null || g.Path == null) return;
            string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            try { Process.Start(explorer, "/select,\"" + g.Path + "\""); }
            catch (Win32Exception) { }
        }

        void ShowProperties()
        {
            Group g = SelectedGroup();
            if (g != null && g.Path != null) Native.ShowFileProperties(g.Path, Handle);
        }

        string SearchTerm(Group g)
        {
            ServiceInfo s = SelectedService();
            if (s != null) return s.Name + " Windows service";
            return g.Exe + (g.Company != null ? " " + g.Company : "");
        }

        void SearchWeb()
        {
            Group g = SelectedGroup();
            if (g != null) OpenUrl("https://duckduckgo.com/?q=" + Uri.EscapeDataString(SearchTerm(g)));
        }

        static void OpenUrl(string url)
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Win32Exception) { }
        }

        void SaveReport()
        {
            if (snap == null) return;
            using (var dialog = new SaveFileDialog())
            {
                dialog.Title = "Save Service Watch report";
                dialog.Filter = "Text file (*.txt)|*.txt";
                dialog.FileName = "Service Watch " + snap.Time.ToString("yyyy-MM-dd HHmm") + ".txt";
                dialog.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                var doc = new TextDoc();
                new DetailWriter(doc, snap, collector.Names, pal, isAdmin, settings.Earlier, null)
                    .Report(Views.Network(snap, collector.Names, false, settings.Earlier, ""));
                try { File.WriteAllText(dialog.FileName, doc.ToString(), new UTF8Encoding(true)); }
                catch (Exception ex) { MessageBox.Show(this, "Couldn't save the report: " + ex.Message, "Service Watch"); }
            }
        }

        void RestartAsAdmin()
        {
            if (isAdmin) return;
            SaveSettings();
            Program.ReleaseInstance();
            try
            {
                Process.Start(new ProcessStartInfo(Application.ExecutablePath) { UseShellExecute = true, Verb = "runas" });
                stopping = true;
                Close();
            }
            catch (Win32Exception)
            {
                Program.ClaimInstance(this); // the UAC prompt was declined: keep running as we are
            }
        }

        void About()
        {
            MessageBox.Show(this,
                "Service Watch " + Program.Version + "\n\n" +
                "Shows every program and Windows service using the network, where it connects, " +
                "and what it is.\n\n" +
                "It reads Windows' own connection tables, process list and service list. Nothing is sent " +
                "anywhere: names for addresses come from your PC's DNS cache and your own DNS server, and " +
                "signatures are checked offline. \"Who owns this address?\" and \"Search the web\" only open " +
                "your browser when you click them.",
                "About Service Watch", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        void TakeScreenshot()
        {
            try
            {
                using (Bitmap b = Native.Capture(this)) b.Save(screenshotPath, System.Drawing.Imaging.ImageFormat.Png);
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(screenshotPath + ".error.txt", ex.ToString()); } catch (Exception) { }
            }
            stopping = true;
            Close();
        }
    }
}
