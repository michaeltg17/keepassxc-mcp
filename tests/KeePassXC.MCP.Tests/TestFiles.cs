namespace KeePassXC.MCP.Tests;

/// <summary>The files this program leaves beside its config.json, named HERE, in the test project.
///
/// Duplicating the names is the point. Asked of the product, "where is the pending request?" is a question
/// the product answers from its own private constant — so a rename on either side moves the test with it and
/// nothing on disk had to keep its shape. Spelled out here, a test asks the question the only other reader
/// of these files can ask, which is by name: the product moving or renaming one of them breaks that test,
/// and that is the claim the test was making all along (SPEC.md INV-K: between these two processes the file
/// is the API).
///
/// Deliberately no reader or writer here beyond naming a path — what the files CONTAIN is asserted at each
/// test that cares, as JSON, because that is the part with a contract.</summary>
internal sealed class TestFiles
{
    /// <summary>The names as they are on disk, each written once, in the words a person editing that
    /// config directory would type.</summary>
    public const string ConfigJson = "config.json";
    public const string PendingRequestJson = "pending-request.json";
    public const string StateJson = "state.json";
    public const string ProvenanceJson = "provenance.json";
    public const string ReaderSessionJson = "reader-session.json";

    /// <summary>One request file and one answer file per reader request, each named by that request's id
    /// (#87). A test counting these is counting the queue itself, so the prefix is written here.</summary>
    public const string ReaderCommandPrefix = "reader-command.";
    public const string ReaderResultPrefix = "reader-result.";

    public TestFiles(string dir) => Dir = dir;

    public string Dir { get; }

    public string ConfigFile => Path.Combine(Dir, ConfigJson);

    public string PendingFile => Path.Combine(Dir, PendingRequestJson);

    public string StateFile => Path.Combine(Dir, StateJson);

    public string ProvenanceFile => Path.Combine(Dir, ProvenanceJson);

    public string ReaderSessionFile => Path.Combine(Dir, ReaderSessionJson);

    public string ReaderCommandFile(string id) => Path.Combine(Dir, ReaderCommandPrefix + id + ".json");

    public string ReaderResultFile(string id) => Path.Combine(Dir, ReaderResultPrefix + id + ".json");

    /// <summary>The queue as a directory listing — the only way to see two requests at once, which is the
    /// property #87 is about.</summary>
    public string[] ReaderCommandFiles() =>
        Directory.Exists(Dir) ? Directory.GetFiles(Dir, ReaderCommandPrefix + "*.json") : [];

    public string[] ReaderResultFiles() =>
        Directory.Exists(Dir) ? Directory.GetFiles(Dir, ReaderResultPrefix + "*.json") : [];
}
