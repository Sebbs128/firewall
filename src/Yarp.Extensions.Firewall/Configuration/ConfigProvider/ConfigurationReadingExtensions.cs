using System.Globalization;

using Microsoft.Extensions.Configuration;

namespace Yarp.Extensions.Firewall.Configuration.ConfigProvider;

// from https://github.com/microsoft/reverse-proxy/blob/main/src/ReverseProxy/Configuration/ConfigProvider/ConfigurationReadingExtensions.cs
internal static class ConfigurationReadingExtensions
{

    extension(IConfiguration configuration)
    {
        internal int? ReadInt32(string name)
        {
            return configuration[name] is string value
                ? int.Parse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture)
                : null;
        }
        internal uint? ReadUInt32(string name)
        {
            return configuration[name] is string value
                ? uint.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture)
                : null;
        }

        internal TEnum? ReadEnum<TEnum>(string name) where TEnum : struct
        {
            return configuration[name] is string value
                ? Enum.Parse<TEnum>(value, ignoreCase: true)
                : null;
        }

        internal bool? ReadBool(string name)
        {
            return configuration[name] is string value
                ? bool.Parse(value)
                : null;
        }
    }

    extension(IConfigurationSection section)
    {
        internal uint[]? ReadUIntArray()
        {
            if (section.GetChildren() is var children && !children.Any())
            {
                return null;
            }

            return [.. children.Select(s => uint.Parse(s.Value!, NumberStyles.None, CultureInfo.InvariantCulture))];
        }

        internal string[]? ReadStringArray()
        {
            if (section.GetChildren() is var children && !children.Any())
            {
                return null;
            }

            return [.. children.Select(s => s.Value!)];
        }
    }
}
