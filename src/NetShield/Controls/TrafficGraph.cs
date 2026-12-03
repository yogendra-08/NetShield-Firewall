using System.Globalization;
using System.Windows;
using System.Windows.Media;
using NetShield.Utilities;

namespace NetShield.Controls;

/// <summary>Lightweight line chart for two rate series (download / upload). Draws directly, no charting package.</summary>
public sealed class TrafficGraph : FrameworkElement
{
    private const int WindowSize = 120;

    public static readonly DependencyProperty DownloadSeriesProperty = DependencyProperty.Register(
        nameof(DownloadSeries), typeof(IReadOnlyList<double>), typeof(TrafficGraph),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty UploadSeriesProperty = DependencyProperty.Register(
        nameof(UploadSeries), typeof(IReadOnlyList<double>), typeof(TrafficGraph),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty DownloadBrushProperty = DependencyProperty.Register(
        nameof(DownloadBrush), typeof(Brush), typeof(TrafficGraph),
        new FrameworkPropertyMetadata(Brushes.Cyan, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty UploadBrushProperty = DependencyProperty.Register(
        nameof(UploadBrush), typeof(Brush), typeof(TrafficGraph),
        new FrameworkPropertyMetadata(Brushes.MediumPurple, FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<double>? DownloadSeries { get => (IReadOnlyList<double>?)GetValue(DownloadSeriesProperty); set => SetValue(DownloadSeriesProperty, value); }
    public IReadOnlyList<double>? UploadSeries { get => (IReadOnlyList<double>?)GetValue(UploadSeriesProperty); set => SetValue(UploadSeriesProperty, value); }
    public Brush DownloadBrush { get => (Brush)GetValue(DownloadBrushProperty); set => SetValue(DownloadBrushProperty, value); }
    public Brush UploadBrush { get => (Brush)GetValue(UploadBrushProperty); set => SetValue(UploadBrushProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        const double left = 64, top = 10, bottom = 6, right = 6;
        double width = ActualWidth - left - right, height = ActualHeight - top - bottom;
        if (width < 20 || height < 20) return;

        var down = DownloadSeries ?? Array.Empty<double>();
        var up = UploadSeries ?? Array.Empty<double>();
        var peak = Math.Max(down.Count == 0 ? 0 : down.Max(), up.Count == 0 ? 0 : up.Max());
        var max = Math.Max(1024, peak * 1.15);

        var gridPen = new Pen(new SolidColorBrush(Color.FromRgb(0x23, 0x2A, 0x36)), 1);
        var labelBrush = new SolidColorBrush(Color.FromRgb(0x8B, 0x94, 0xA7));
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;

        for (var i = 0; i <= 4; i++)
        {
            var y = top + height * i / 4;
            dc.DrawLine(gridPen, new Point(left, y), new Point(left + width, y));
            var label = new FormattedText(ByteFormatter.FormatRate(max * (4 - i) / 4), CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight, new Typeface("Segoe UI"), 11, labelBrush, dpi);
            dc.DrawText(label, new Point(left - label.Width - 8, y - label.Height / 2));
        }

        DrawSeries(dc, down, DownloadBrush, left, top, width, height, max);
        DrawSeries(dc, up, UploadBrush, left, top, width, height, max);
    }

    private static void DrawSeries(DrawingContext dc, IReadOnlyList<double> series, Brush brush,
        double left, double top, double width, double height, double max)
    {
        if (series.Count < 2) return;

        var step = width / (WindowSize - 1);
        var offset = WindowSize - series.Count;   // right-align so new data appears on the right edge
        var points = new List<Point>(series.Count);
        for (var i = 0; i < series.Count; i++)
        {
            var x = left + (offset + i) * step;
            var y = top + height - Math.Min(series[i] / max, 1) * height;
            points.Add(new Point(x, y));
        }

        var geometry = new StreamGeometry();
        using (var ctx = geometry.Open())
        {
            ctx.BeginFigure(points[0], false, false);
            ctx.PolyLineTo(points.Skip(1).ToList(), true, true);
        }
        geometry.Freeze();
        dc.DrawGeometry(null, new Pen(brush, 1.8) { LineJoin = PenLineJoin.Round }, geometry);
    }
}
