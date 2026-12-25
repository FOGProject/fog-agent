// Setup receives one quoted argument. Windows treats backslashes before
// quotes specially, including a final run before the closing quote.
//
// Only a first install or an upgrade takes the list. Windows Installer lets
// a user without administrator rights start a repair, and Setup runs as
// SYSTEM, so a repair must not add an approval. It fails with a message
// instead of ignoring the list.
function QuoteProfileSPKIs() {
    if (Session.Property("Installed")) {
        var record = Session.Installer.CreateRecord(1);
        record.StringData(0) = "[1]";
        record.StringData(1) = "PROFILESPKIS is only for an install or an upgrade. To add approvals to this agent, "
            + "stop the service and run fog-agent setup --profile-spkis from an administrator prompt.";
        Session.Message(0x01000000, record); // msiMessageTypeError
        return 3; // msiDoActionStatusFailure
    }
    var value = "" + Session.Property("PROFILESPKIS");
    value = value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1');
    Session.Property("ProfileSPKIArgument") = value;
    return 1; // msiDoActionStatusSuccess
}
