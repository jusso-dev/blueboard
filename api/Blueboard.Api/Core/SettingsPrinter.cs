using System.Reflection;
using System.Text;

namespace Blueboard.Api.Core;

/// <summary>
/// Record ToString for settings: a record's generated printer writes every property, so a settings object in a log
/// line or exception message would carry connection strings, keys and tokens. Any string property whose name says it
/// can hold a credential (Url, Key, Token, Secret, Password) prints only whether it is set, so a new secret field is
/// covered without remembering to list it. Nested settings records print through their own redacting ToString.
/// </summary>
internal static class SettingsPrinter
{
    private static readonly string[] Sensitive = ["Url", "Key", "Token", "Secret", "Password"];

    public static bool Print(object settings, StringBuilder b)
    {
        var first = true;
        foreach (var p in settings.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (p.GetIndexParameters().Length > 0) continue;
            if (!first) b.Append(", ");
            first = false;
            b.Append(p.Name).Append(" = ");
            var v = p.GetValue(settings);
            if (p.PropertyType == typeof(string) && Sensitive.Any(s => p.Name.Contains(s, StringComparison.Ordinal)))
                b.Append(v is null ? "unset" : "(set)");
            else if (v is string[] list)
                b.Append('[').Append(string.Join(", ", list)).Append(']');
            else
                b.Append(v);
        }
        return !first;
    }
}
