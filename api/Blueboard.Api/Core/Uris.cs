namespace Blueboard.Api.Core;

public static class Uris
{
    /// <summary>
    /// The URL's host in ASCII form. <see cref="Uri.IdnHost"/> throws for a host that isn't valid IDN, which Uri itself
    /// accepts, so a crafted URL in incident evidence or a request could fail the whole call. Such a host comes back as
    /// written instead: it still matches a protected parent domain, and never matches an exact allowlist.
    /// </summary>
    public static string AsciiHost(this Uri uri)
    {
        try { return uri.IdnHost; }
        catch (UriFormatException) { return uri.Host; }
    }
}
