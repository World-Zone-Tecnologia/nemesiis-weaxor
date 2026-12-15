/*
   Detection rules for the NemesIIS (CVE-2026-142748) exploitation campaign of December 2026
   and the Weaxor ransomware deployed through it.
   Author: World Zone
   License: Detection Rule License (DRL) 1.1
*/

rule WZ_Weaxor_Encryptor_Dec2026
{
    meta:
        description = "Weaxor (Mallox/TargetCompany family) encryptor with embedded LSASS credential-theft module, deployed through NemesIIS"
        author = "World Zone"
        date = "2026-12-11"
        reference_sha256 = "0C1ABD84493B0F6B8599C643FDFA448C3F48B50035F2DF16E09F4D1F803E39B7"
        note = "Built from strings extracted from the sample; ASCII strings are MSVC RTTI names, wide strings are UTF-16LE"
    strings:
        $url1 = "/Ujdu8jjooue/biweax.php" wide
        $url2 = "193.143.1.163" wide
        $url3 = "91.215.85.158:18322" wide
        $rtti1 = ".?AVSekurLSA@mimi@meta@@" ascii
        $rtti2 = ".?AVLsassProcess@win32@mimi@meta@@" ascii
        $rtti3 = ".?AVMSTSC@rdp@win32@mimi@meta@@" ascii
        $rtti4 = ".?AVCredsItem@telemetry@meta@@" ascii
        $rtti5 = ".?AVIProcessDumper@win32@mimi@meta@@" ascii
        $rtti6 = ".?AVCoreChaCha@@" ascii
        $rtti7 = ".?AVCoreAESCTR@@" ascii
        $note = "RECOVERY INFORMATION.txt" wide
        $tel = " --tel=" wide
        $ua = "rv:132.0) Gecko/20100101 Firefox/132.0" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        ( any of ($url*) or ( $note and 3 of ($rtti*) ) or ( $tel and $ua and 2 of ($rtti*) ) )
}

rule WZ_Weaxor_Rox_Encrypted_File_Footer
{
    meta:
        description = "File encrypted by the Weaxor build seen in this campaign: last four bytes 44 33 24 13"
        author = "World Zone"
        date = "2026-12-11"
        note = "Scope the scan to files modified after the suspected intrusion to keep false positives low"
    condition:
        filesize > 64 and uint32be(filesize - 4) == 0x44332413
}

rule WZ_NemesIIS_ReverseShell_rb_ps1
{
    meta:
        description = "Base64 UTF-16LE PowerShell TCP reverse shell written to C:\\Windows\\Temp\\rb.ps1 through NemesIIS"
        author = "World Zone"
        date = "2026-12-11"
        reference_sha256 = "f2069dff878057ee1df733f6372f6688a9d753ff8a6fea99ad893c7bdf1f7806"
    strings:
        $tcp = "New-Object Net.Sockets.TcpClient(" wide base64
        $iex = "(iex $d 2>&1 | Out-String)" wide base64
        $prompt = "+'PS '+(Get-Location).Path+'> '" wide base64
    condition:
        filesize < 20KB and $tcp and ( $iex or $prompt )
}

rule WZ_NemesIIS_VB_Cmd_Webshell
{
    meta:
        description = "Minimal VB.NET ASPX webshell dropped through NemesIIS: runs cmd.exe /c with the c parameter"
        author = "World Zone"
        date = "2026-12-11"
        reference_sha256 = "B36A324B269F4A5CC752AD1797B276D0F56156FF832C988E8B2ECD50E531294E"
    strings:
        $lang = "Page Language=\"VB\"" ascii nocase
        $p1 = "FileName=\"cmd.exe\"" ascii nocase
        $p2 = "Arguments=\"/c \"+Request(\"c\")" ascii nocase
        $p3 = "StandardOutput.ReadToEnd()" ascii
    condition:
        filesize < 4KB and $lang and $p1 and $p2 and $p3
}

rule WZ_NemesIIS_XMRig_Kit_Config
{
    meta:
        description = "XMRig config.json dropped as C:\\ProgramData\\netsrv\\config.json by the NemesIIS mining kit"
        author = "World Zone"
        date = "2026-12-11"
        reference_sha256 = "0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3"
    strings:
        $wallet = "8BKB5767ct7iZwGffgmB9HQAA1WtBXh2Nimgsq7vxskT5fwjbePKbbvLRYaTBTpvZRRVt4AaaxNxDZqkiCHu8cNK1pPg9jn" ascii
        $pool = "104.243.43.115:443" ascii
    condition:
        filesize < 50KB and any of them
}

rule WZ_NemesIIS_Python_EtherHiding_Bot
{
    meta:
        description = "Python bot that resolves its C2 from an Ethereum contract, dropped through NemesIIS in C:\\Windows\\Temp\\EdgeComponentStaging"
        author = "World Zone"
        date = "2026-12-11"
        reference_sha256 = "de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728"
    strings:
        $contract = "0xe2204a0869ace9db931fb79730ae9fa867a67de8" ascii nocase
        $selector = "0x7d434425" ascii
        $build = "aa3e9988-5b7b-4f72-89ee-ae797b369ba1" ascii
    condition:
        filesize < 2MB and ( $contract or ( $selector and $build ) )
}

rule WZ_NemesIIS_Exploit_In_IIS_Log
{
    meta:
        description = "IIS W3C log containing a NemesIIS exploit request (VB.NET payload in the URL and /.../ traversal into WinSxS)"
        author = "World Zone"
        date = "2026-12-11"
    strings:
        $t1 = "/.../" ascii
        $t2 = "/WinSxS/" ascii nocase
        $p1 = "#If+P=0" ascii
        $p2 = "#Const+P=1" ascii
        $p3 = "Sub+R(__ctrl)" ascii
    condition:
        $t1 and $t2 and 1 of ($p*)
}
