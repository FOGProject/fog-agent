// Setup receives one quoted argument. Windows treats backslashes before
// quotes specially, including a final run before the closing quote.
function QuoteProfileSPKIs() {
    var value = "" + Session.Property("PROFILESPKIS");
    value = value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1');
    Session.Property("ProfileSPKIArgument") = value;
    return 1; // msiDoActionStatusSuccess
}
