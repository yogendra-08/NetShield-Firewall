using System.Globalization;
using System.Windows.Data;

namespace NetShield.Converters;

/// <summary>Binds a RadioButton to an enum property: ConverterParameter is the enum member name.</summary>
public sealed class EnumBooleanConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is not null && parameter is not null && value.ToString() == parameter.ToString();

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true && parameter is not null
            ? Enum.Parse(targetType, parameter.ToString()!)
            : Binding.DoNothing;
}
