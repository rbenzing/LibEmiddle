namespace LibEmiddle.Core;

/// <summary>
/// The locations the library uses when the caller does not choose one.
/// </summary>
/// <remarks>
/// This is the only place those locations are defined. Everything that stores data without
/// being given a path asks here, so the defaults cannot drift apart between components.
/// </remarks>
internal static class StoragePaths
{
    /// <summary>
    /// Redirects every default location to a directory of the caller's choosing. It exists so
    /// that the test suite never reads or writes the real user profile; production code does
    /// not set it.
    /// </summary>
    internal static string? RootOverride { get; set; }

    /// <summary>The directory that holds all of the library's default storage.</summary>
    public static string Root => RootOverride ?? Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "LibEmiddle");

    /// <summary>Stored keys, and the list of consumed one-time prekeys.</summary>
    public static string Keys => Path.Combine(Root, "Keys");

    /// <summary>Persisted sessions and cached peer bundles.</summary>
    public static string Sessions => Path.Combine(Root, "Sessions");

    /// <summary>The linked-devices file.</summary>
    public static string Devices => Path.Combine(Root, "Devices");

    /// <summary>
    /// The master key that wraps stored keys on platforms without an operating system key
    /// protection service. It lives in the user's profile, apart from application data, so
    /// that a copy of the application data alone does not include the key that opens it.
    /// </summary>
    public static string MasterKeyFile => RootOverride != null
        ? Path.Combine(RootOverride, "master.key")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".libemiddle", "master.key");
}
