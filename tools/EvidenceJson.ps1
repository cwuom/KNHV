$evidenceJsonTokenPattern = @'
(?x)\G(?:
    "(?<name>(?>[^"\\\x00-\x1f]+|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*)"
        (?<member>[\x20\t\r\n]*:)?
    | (?<open>\{) | (?<close>\})
    | (?>[\x20\t\r\n,\[\]]+|true|false|null
         |-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)+
)
'@

function Assert-UniqueJsonProperties([string]$Text, [string]$ArtifactName) {
    # scan member names before the object converter can collapse repeated keys
    $scopes = [Collections.Generic.Stack[object]]::new()
    $offset = 0
    foreach ($token in [regex]::Matches($Text, $evidenceJsonTokenPattern)) {
        $offset = $token.Index + $token.Length
        if ($token.Groups['member'].Success) {
            $name = $token.Groups['name'].Value
            if ($name.Contains('\')) {
                # keep date-shaped names as text while matching the converter's escapes
                $decoded = ConvertFrom-Json -InputObject ('{"name":"@' + $name + '"}')
                $name = $decoded.name.Substring(1)
            }
            if (!$scopes.Peek().Add($name)) {
                throw "duplicate JSON property in ${ArtifactName}: $name"
            }
        } elseif ($token.Groups['open'].Success) {
            $scopes.Push([Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase))
        } elseif ($token.Groups['close'].Success) {
            [void]$scopes.Pop()
        }
    }
    if ($offset -ne $Text.Length) { throw "invalid JSON token in $ArtifactName" }
}
