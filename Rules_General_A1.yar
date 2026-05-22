rule Aurora_Test_Rule
{
    meta:
        description = "Aurora Security Test Rule"
        author = "Aurora Security Team"
        date = "2024-01-01"
        threat_level = "medium"

    strings:
        $MZ_HEADER = { 4D 5A }
        $PE_SIG = { 50 45 00 00 }
        $UPX_SIG = { UPX0 }
        $ASPACK_SIG = { ASPack }

        $suspicious_api_1 = "VirtualAlloc" ascii
        $suspicious_api_2 = "WriteProcessMemory" ascii
        $suspicious_api_3 = "CreateRemoteThread" ascii

        $suspicious_string_1 = "kernel32.dll" ascii
        $suspicious_string_2 = "ntdll.dll" ascii

    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x4550 and
        (
            $UPX_SIG or
            $ASPACK_SIG or
            all of ($suspicious_api_*)
        )
}
