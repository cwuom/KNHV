function New-CandidatePeFixture([string]$File, [uint32]$ImageSize) {
    $bytes = [byte[]]::new(512)
    [BitConverter]::GetBytes([uint16]0x5a4d).CopyTo($bytes, 0)
    [BitConverter]::GetBytes([uint32]0x80).CopyTo($bytes, 0x3c)
    [BitConverter]::GetBytes([uint32]0x4550).CopyTo($bytes, 0x80)
    [BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes, 0x84)
    [BitConverter]::GetBytes([uint32]0x638f9f4e).CopyTo($bytes, 0x88)
    [BitConverter]::GetBytes([uint16]0xf0).CopyTo($bytes, 0x94)
    [BitConverter]::GetBytes([uint16]0x020b).CopyTo($bytes, 0x98)
    [BitConverter]::GetBytes($ImageSize).CopyTo($bytes, 0xd0)
    [BitConverter]::GetBytes([uint32]0x123456).CopyTo($bytes, 0xd8)
    [IO.File]::WriteAllBytes($File, $bytes)
}
