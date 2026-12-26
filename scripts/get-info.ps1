# Ask a unified_server for GET_INFO_JSON and print the answer, one line of
# JSON. For Windows: it needs nothing but the PowerShell that comes with it.
#
#   powershell -ExecutionPolicy Bypass -File scripts\get-info.ps1 -Url ws://127.0.0.1:8091
#
# The answer has the server's role, schema_version, the bins and dpf_n of the
# INDEX and CHUNK tables, and its gas and credit settings. To read one field:
#
#   $info = powershell -ExecutionPolicy Bypass -File scripts\get-info.ps1 -Url ws://127.0.0.1:8091 | ConvertFrom-Json
#   $info.role
#
# Exit code 0 with the JSON on stdout; 1 with the error on stderr when the
# server cannot be reached within 5 seconds or answers something else.
#
# `bpir-node status` asks the same of the services in node.toml and prints
# their role. crates/node/manager/tests/local_dpf.rs does it in a test, with a
# DPF query after it.
#
# Keep this file ASCII: Windows PowerShell 5.1 reads a script without a
# byte-order mark in the system's code page.

param(
    [Parameter(Mandatory = $true)][string]$Url
)

# A failed request ends the script with a non-zero exit code.
$ErrorActionPreference = "Stop"

$socket = [System.Net.WebSockets.ClientWebSocket]::new()
$cts = [System.Threading.CancellationTokenSource]::new(5000)
$stream = [System.IO.MemoryStream]::new()
try {
    # A task without a result still returns a VoidTaskResult object, which
    # PowerShell would print: discard it.
    $null = $socket.ConnectAsync([Uri]$Url, $cts.Token).GetAwaiter().GetResult()
    $request = [byte[]]@(1, 0, 0, 0, 3)
    $null = $socket.SendAsync(
        [ArraySegment[byte]]::new($request),
        [System.Net.WebSockets.WebSocketMessageType]::Binary,
        $true,
        $cts.Token
    ).GetAwaiter().GetResult()

    $buffer = [byte[]]::new(65536)
    do {
        $result = $socket.ReceiveAsync(
            [ArraySegment[byte]]::new($buffer),
            $cts.Token
        ).GetAwaiter().GetResult()
        $stream.Write($buffer, 0, $result.Count)
    } while (-not $result.EndOfMessage)

    $frame = $stream.ToArray()
    if ($frame.Length -lt 5 -or $frame[4] -ne 3) {
        throw "Unexpected GET_INFO_JSON response"
    }
    [System.Text.Encoding]::UTF8.GetString($frame, 5, $frame.Length - 5)
}
finally {
    $stream.Dispose()
    $cts.Dispose()
    $socket.Dispose()
}
