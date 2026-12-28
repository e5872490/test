#Requires -Version 5.1
<#
.SYNOPSIS
    Аудит правил межсетевого экрана по HTML-выгрузке (policy.html) и списку IP (ip.txt).

.DESCRIPTION
    Скрипт читает HTML-таблицу правил (ищет таблицу по id/class rules/policy, а если
    не находит — таблицу с заголовками SOURCE, DESTINATION, ACTION), список ip.txt
    (строки "#..." — комментарий к следующему блоку IP) и формирует отчёт:
      - Summary: сколько всего правил и сколько найдено по каждому типу;
      - Findings: RuleNumber, RuleName, Source, Destination, Service, Action,
                  FindingType, Details, MatchedIPComment;
      - IP_Matches: правила, где найден IP из ip.txt, с комментарием.

    Эвристики (подробно описаны в коде рядом с проверками):
      A. RDP / удалённый доступ: порты 3389, 22, 23, 5900, 5985, 5986, 445 и имена
         сервисов RDP/Remote Desktop/ms-wbt-server/Terminal Services; внешний источник
         (Any, *, 0.0.0.0/0, внешние IP не из ip.txt и не RFC1918) → внутреннее назначение.
         Отдельно: RDP_ANY_TO_ANY и RDP_EXTERNAL_TO_INTERNAL.
      B. Устаревшие: SHADOWED (выше Any/Any/Any Accept), UNREACHABLE (выше Any/Any/Any
         Deny), UNUSED_ZERO_HIT (hit count = 0), BROKEN_OBJECT_REFERENCE (имя не найдено
         в таблицах объектов, если такие таблицы есть), OLD_RULE (дата старше 2 лет).
      C. Широкие/лишние: PERMISSIVE_ANY (Any/Any/Any Accept), TOO_WIDE, NO_LOGGING,
         DUPLICATE.
      D. IP из ip.txt: точные IP, CIDR и диапазоны; для групп — эвристическое
         «возможное совпадение» (POSSIBLE_GROUP_MATCH) по имени/комментарию.

    Внешние модули:
      - ImportExcel — НЕ обязателен: используется для Excel, если установлен; иначе
        создаётся .xlsx через Excel COM, а при его отсутствии — CSV.
      - PSWritePDF — НЕ обязателен: PDF формируется из HTML через Word COM
        (ExportAsFixedFormat). Если Word недоступен — переход к Excel/CSV.
    Скрипт не использует Internet Explorer COM. Для больших HTML читает файл один раз
    в память (байты), регулярные выражения имеют таймаут.

    ВАЖНО: сохраняйте файл в UTF-8 с BOM, иначе PowerShell 5.1 исказит кириллицу.
    Требуется Windows PowerShell 5.1 или PowerShell 7+.

.PARAMETER HtmlPath
    Путь к HTML-выгрузке правил. По умолчанию policy.html рядом со скриптом.

.PARAMETER IpFilePath
    Путь к ip.txt. По умолчанию ip.txt рядом со скриптом.

.PARAMETER OutputBase
    Базовое имя выходных файлов без расширения. По умолчанию policy-audit-report
    рядом со скриптом. Создаются: <OutputBase>.pdf (или .xlsx / .csv) и
    <OutputBase>-report.html.

.PARAMETER AlsoExcel
    Дополнительно сохранить Excel даже при успешно сформированном PDF.

.PARAMETER MaxHtmlSizeMB
    Максимальный размер HTML в МБ (по умолчанию 200). Если файл больше 50 МБ,
    выводится предупреждение; при превышении лимита — ошибка.

.PARAMETER RegexTimeoutSeconds
    Таймаут регулярных выражений, секунд (по умолчанию 60).

.EXAMPLE
    .\policy_audit.ps1 -HtmlPath .\policy.html -IpFilePath .\ip.txt

.NOTES
    Эвристики намеренно консервативны и не заменяют ручной разбор политик.
#>
[CmdletBinding()]
param(
    [string]$HtmlPath,
    [string]$IpFilePath,
    [string]$OutputBase,
    [switch]$AlsoExcel,
    [int]$MaxHtmlSizeMB = 200,
    [int]$RegexTimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

$script:RegexTimeout = [TimeSpan]::FromSeconds([Math]::Max(5, $RegexTimeoutSeconds))
$script:Warnings = New-Object 'System.Collections.Generic.List[string]'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:Now = Get-Date
$script:HasTrackColumn = $false
$script:HasHitColumn = $false
$script:HasTimeColumn = $false
$script:ObjectTablesFound = 0

# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

function New-Rx {
    param(
        [Parameter(Mandatory=$true)][string]$Pattern,
        [System.Text.RegularExpressions.RegexOptions]$Options = [System.Text.RegularExpressions.RegexOptions]::Compiled
    )
    try {
        return New-Object System.Text.RegularExpressions.Regex($Pattern, $Options, $script:RegexTimeout)
    } catch {
        throw "Ошибка регулярного выражения '$Pattern': $($_.Exception.Message)"
    }
}

# Регулярные выражения (один раз; с таймаутом)
$script:RxScriptStyle = New-Rx '(?is)<(script|style)\b[^>]*>.*?</\1>'
$script:RxComment     = New-Rx '(?s)<!--.*?-->'
$script:RxBr          = New-Rx '(?i)<br\s*/?>'
$script:RxBlockClose  = New-Rx '(?i)</(p|div|tr|li|h[1-6]|td|th)>'
$script:RxTags        = New-Rx '<[^>]+>'
$script:RxSpaces      = New-Rx '\s+'
$script:RxTable       = New-Rx '(?is)<table\b([^>]*)>(.*?)</table>'
$script:RxTr          = New-Rx '(?is)<tr\b[^>]*>(.*?)</tr>'
$script:RxTd          = New-Rx '(?is)<t[dh]\b[^>]*>(.*?)</t[dh]>'

$octet = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
$script:RxIpv4  = New-Rx "(?<![\d.])($octet(?:\.$octet){3})(?![\d.])"
$script:RxCidr  = New-Rx "(?<![\d.])($octet(?:\.$octet){3})/(\d{1,2})(?![\d.])"
$script:RxRange = New-Rx "(?<![\d.])($octet(?:\.$octet){3})\s*[-–—]\s*($octet(?:\.$octet){3})(?![\d.])"
$script:RxPort  = New-Rx '(?<![A-Za-zА-Яа-я\d.])(\d{1,5})(?![A-Za-zА-Яа-я\d.])'

# Служебные слова, которые не считаем именами объектов/групп
$script:BuiltinNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$builtinList = @(
    'any','all','any-ipv4','any-ipv6','any ipv4','any ipv6','any4','any6','any-ip','any ip',
    'tcp','udp','icmp','icmpv6','ip','ipv4','ipv6','gre','esp','ah','sctp','igmp',
    'http','https','dns','domain','smtp','smtps','pop3','imap','ssh','telnet','ftp','tftp',
    'ntp','snmp','dhcp','ldap','ldaps','kerberos','rdp','smb','cifs','netbios','winrm','vnc',
    'rsh','sip','bgp','ospf','eigrp','rip','l2tp','pppoe','ike','isakmp','nat','pat','www',
    'web','mail','none','never','local','lan','wan','dmz','inside','outside','internal','external',
    'private','public','corp','guest','trust','untrust','management','admin','mgmt','default',
    'allow','accept','deny','drop','permit','block','reject','discard','pass','любой','все','всё',
    'нет','да','вкл','выкл','разрешить','запретить','любая','любые',
    'remote desktop','remote','desktop','ms-wbt-server','terminal services','terminal','services','microsoft'
)
foreach ($b in $builtinList) { [void]$script:BuiltinNames.Add($b) }

$script:StopWords = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($w in @('группа','group','groups','сеть','network','subnet','подсеть','vlan','vpn','для','and','the','of','ip','ipv4','ipv6','зона','zone','адрес','address','сегмент','segment')) {
    [void]$script:StopWords.Add($w)
}

function Convert-CellText {
    param([string]$Html)
    if ([string]::IsNullOrEmpty($Html)) { return '' }
    $s = $script:RxScriptStyle.Replace($Html, ' ')
    $s = $script:RxComment.Replace($s, ' ')
    $s = $script:RxBr.Replace($s, ' ')
    $s = $script:RxBlockClose.Replace($s, ' ')
    $s = $script:RxTags.Replace($s, ' ')
    try {
        $s = [System.Net.WebUtility]::HtmlDecode($s)
    } catch {
        try {
            Add-Type -AssemblyName System.Web -ErrorAction Stop
            $s = [System.Web.HttpUtility]::HtmlDecode($s)
        } catch { }
    }
    $s = $script:RxSpaces.Replace($s, ' ').Trim()
    return $s
}

function Convert-HtmlToPlainText {
    param([string]$Html)
    return Convert-CellText $Html
}

<#
    Читает файл один раз в байтах, определяет BOM/UTF-8/cp1251.
    Возвращает строку целиком. Для HTML это необходимо для регулярных выражений
    по таблицам; повторное чтение файла не выполняется.
#>
function Read-TextFileAuto {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [long]$MaxBytes = 0
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Файл не найден: $Path"
    }
    $fi = Get-Item -LiteralPath $Path
    if ($MaxBytes -gt 0 -and $fi.Length -gt $MaxBytes) {
        throw ("Файл {0} имеет размер {1:N1} МБ, это больше допустимого лимита {2:N1} МБ. Увеличьте -MaxHtmlSizeMB." -f $Path, ($fi.Length / 1MB), ($MaxBytes / 1MB))
    }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0) { return '' }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    try {
        $utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
        return $utf8Strict.GetString($bytes)
    } catch { }
    $latin = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
    if ($latin -match '(?i)charset\s*=\s*["'']?\s*(windows-1251|cp1251)') {
        return [System.Text.Encoding]::GetEncoding(1251).GetString($bytes)
    }
    return [System.Text.Encoding]::Default.GetString($bytes)
}

function Test-AnyValue {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $s = ($Value -replace '\s+', ' ').Trim().ToLowerInvariant()
    if ($s -in @('any','all','*','any-ipv4','any-ipv6','any ipv4','any ipv6','any-ip','any ip','any4','any6','0.0.0.0/0','::/0','любой','любая','любые','все','всё')) {
        return $true
    }
    if ($s -match '(^|[\s,;(/|])any(-ipv4|-ipv6| ipv4| ipv6|4|6)?([\s,;)/|]|$)') { return $true }
    if ($s -match '(^|[\s,;(/|])\*([\s,;)/|]|$)' -or $s -match '0\.0\.0\.0/0' -or $s -match '::/0') { return $true }
    return $false
}

function Normalize-Value {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    return (($Value -replace '\s+', ' ').Trim().ToLowerInvariant())
}

function Convert-Ipv4ToUInt64 {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $null }
    $parts = $Ip.Split('.')
    if ($parts.Count -ne 4) { return $null }
    $result = [uint64]0
    foreach ($p in $parts) {
        $n = 0
        if (-not [int]::TryParse($p, [ref]$n)) { return $null }
        if ($n -lt 0 -or $n -gt 255) { return $null }
        $result = ($result * [uint64]256) + [uint64]$n
    }
    return [uint64]$result
}

# RFC1918 + loopback/link-local + CGNAT: считаем не внешними
function Test-PrivateUInt64 {
    param([uint64]$Ip)
    if ($Ip -ge [uint64]167772160  -and $Ip -le [uint64]167772415)  { return $true } # 10.0.0.0/8
    if ($Ip -ge [uint64]2886729728 -and $Ip -le [uint64]2887778303) { return $true } # 172.16.0.0/12
    if ($Ip -ge [uint64]3232235520 -and $Ip -le [uint64]3232301055) { return $true } # 192.168.0.0/16
    if ($Ip -ge [uint64]2130706432 -and $Ip -le [uint64]2130706687) { return $true } # 127.0.0.0/8
    if ($Ip -ge [uint64]2851995648 -and $Ip -le [uint64]2852061183) { return $true } # 169.254.0.0/16
    if ($Ip -ge [uint64]1681915904 -and $Ip -le [uint64]1686110207) { return $true } # 100.64.0.0/10 (CGNAT)
    return $false
}

function Get-ExactIpObjects {
    param([string]$Text)
    $list = New-Object 'System.Collections.Generic.List[object]'
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    foreach ($m in $script:RxIpv4.Matches($Text)) {
        $ip = $m.Groups[1].Value
        $u = Convert-Ipv4ToUInt64 $ip
        if ($null -eq $u) { continue }
        $list.Add([PSCustomObject]@{ Kind='exact'; Display=$ip; Start=[uint64]$u; End=[uint64]$u; Prefix=32 })
    }
    return $list.ToArray()
}

function Get-NetworkObjects {
    param([string]$Text)
    $list = New-Object 'System.Collections.Generic.List[object]'
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    foreach ($m in $script:RxCidr.Matches($Text)) {
        $ip = $m.Groups[1].Value
        $prefix = 0
        if (-not [int]::TryParse($m.Groups[2].Value, [ref]$prefix)) { continue }
        if ($prefix -lt 0 -or $prefix -gt 32) { continue }
        $u = Convert-Ipv4ToUInt64 $ip
        if ($null -eq $u) { continue }
        $hostBits = 32 - $prefix
        if ($hostBits -eq 0) { $mask = [uint64]4294967295 } else { $mask = [uint64]4294967295 - ((([uint64]1) -shl $hostBits) - 1) }
        $start = [uint64]($u -band $mask)
        $end = [uint64]($start -bor ([uint64]4294967295 - $mask))
        $list.Add([PSCustomObject]@{ Kind='cidr'; Display=("{0}/{1}" -f $ip, $prefix); Start=$start; End=$end; Prefix=$prefix })
    }
    foreach ($m in $script:RxRange.Matches($Text)) {
        $ip1 = $m.Groups[1].Value
        $ip2 = $m.Groups[2].Value
        $u1 = Convert-Ipv4ToUInt64 $ip1
        $u2 = Convert-Ipv4ToUInt64 $ip2
        if ($null -eq $u1 -or $null -eq $u2) { continue }
        if ($u1 -gt $u2) { $t = $u1; $u1 = $u2; $u2 = $t; $ip1, $ip2 = $ip2, $ip1 }
        $list.Add([PSCustomObject]@{ Kind='range'; Display=("{0}-{1}" -f $ip1, $ip2); Start=[uint64]$u1; End=[uint64]$u2; Prefix=0 })
    }
    return $list.ToArray()
}

function Test-IpInEntries {
    param([uint64]$Ip, [object[]]$Entries)
    foreach ($e in $Entries) {
        if ($Ip -ge $e.Start -and $Ip -le $e.End) { return $true }
    }
    return $false
}

function Test-NetworkCoveredByEntries {
    param([object]$Net, [object[]]$Entries)
    foreach ($e in $Entries) {
        if ($e.Start -le $Net.Start -and $e.End -ge $Net.End) { return $true }
    }
    return $false
}

function Get-NameTokens {
    param([string]$Text)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $set }
    $lower = $Text.ToLowerInvariant()
    foreach ($m in [regex]::Matches($lower, '[\p{L}\p{N}][\p{L}\p{N}_\-\.]{1,}')) {
        $t = $m.Value
        if ($t.Length -ge 3 -and -not $script:StopWords.Contains($t)) { [void]$set.Add($t) }
    }
    return $set
}

<#
    Разбивает ячейку SOURCE/DESTINATION/SERVICE на кандидатов-имён объектов/групп.
    IP, CIDR, диапазоны IP, порты, протоколы и Any отбрасываются.
#>
function Get-CellNameCandidates {
    param([string]$Cell)
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Cell)) { return @() }
    if (Test-AnyValue $Cell) { return @() }
    $s = $script:RxCidr.Replace($Cell, ' ')
    $s = $script:RxRange.Replace($s, ' ')
    $s = $script:RxIpv4.Replace($s, ' ')
    $parts = $s -split '[,;/\r\n]+'
    foreach ($p0 in $parts) {
        $p = ($p0 -replace '\s+', ' ').Trim()
        if (-not $p) { continue }
        $p = ($p -replace '^(?i)(tcp|udp|icmp|icmpv6|ip|ipv4|ipv6|gre|esp|ah)\s+', '').Trim()
        $p = $p.Trim('"', "'", '(', ')', '[', ']')
        if (-not $p) { continue }
        if ($p -match '^\d+$' -or $p -match '^\d+\s*[-:]\s*\d+$' -or $p -match '^[\d\s\-–—,]+$') { continue }
        $out.Add($p)
        if ($p -match '\s') {
            foreach ($w in ($p -split '\s+')) {
                if ($w.Length -ge 2 -and $w -notmatch '^\d+$') { $out.Add($w) }
            }
        }
    }
    $result = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $out) {
        $c2 = $c.Trim()
        if ($c2.Length -lt 2) { continue }
        if ($script:BuiltinNames.Contains($c2)) { continue }
        if (Test-AnyValue $c2) { continue }
        if ($seen.Add($c2)) { $result.Add($c2) }
    }
    return $result.ToArray()
}

# ---------------------------------------------------------------------------
# Разбор ip.txt
# ---------------------------------------------------------------------------

<#
    ip.txt: строки, начинающиеся с "#", задают комментарий к следующему блоку IP.
    Поддерживаются точные IPv4, CIDR (a.b.c.d/n) и диапазоны (a-b).
    Возвращает: Entries (Start/End/Display/Comment/Group/Kind), Blocks (уникальные
    комментарии с группой, списком IP и токенами для эвристики групп).
#>
function Read-IpFile {
    param([Parameter(Mandatory=$true)][string]$Path)
    $text = Read-TextFileAuto -Path $Path
    $entries = New-Object 'System.Collections.Generic.List[object]'
    $currentComment = ''
    $currentGroup = ''
    $commentBuffer = New-Object 'System.Collections.Generic.List[string]'
    $inCommentBlock = $false

    foreach ($rawLine in ($text -split "\r?\n")) {
        $line = $rawLine.Trim()
        if (-not $line) { continue }
        if ($line.StartsWith('#')) {
            if (-not $inCommentBlock) {
                $commentBuffer.Clear()
                $inCommentBlock = $true
            }
            $c = $line.Substring(1).Trim()
            if ($c) { $commentBuffer.Add($c) }
            $currentComment = ($commentBuffer -join ' | ')
            $g = ''
            $gm = [regex]::Match($currentComment, '(?i)(?:^|[\s|])(?:группа|group)\s*[:=]?\s*([A-Za-zА-Яа-я0-9_.\-]+)')
            if ($gm.Success) { $g = $gm.Groups[1].Value.Trim() }
            $currentGroup = $g
            continue
        }
        # Строка с IP (возможен inline-комментарий после #)
        $inCommentBlock = $false
        $ipPart = $line
        $inline = $line.IndexOf('#')
        if ($inline -gt 0) {
            $ipPart = $line.Substring(0, $inline).Trim()
            $tail = $line.Substring($inline + 1).Trim()
            if ($tail) {
                $currentComment = $tail
                $currentGroup = ''
                $gm = [regex]::Match($tail, '(?i)(?:^|[\s|])(?:группа|group)\s*[:=]?\s*([A-Za-zА-Яа-я0-9_.\-]+)')
                if ($gm.Success) { $currentGroup = $gm.Groups[1].Value.Trim() }
            }
        }
        if (-not $ipPart) { continue }
        $work = $ipPart
        # CIDR
        foreach ($m in $script:RxCidr.Matches($ipPart)) {
            $ip = $m.Groups[1].Value
            $prefix = 0
            if (-not [int]::TryParse($m.Groups[2].Value, [ref]$prefix)) { continue }
            if ($prefix -lt 0 -or $prefix -gt 32) { continue }
            $u = Convert-Ipv4ToUInt64 $ip
            if ($null -eq $u) { continue }
            $hostBits = 32 - $prefix
            if ($hostBits -eq 0) { $mask = [uint64]4294967295 } else { $mask = [uint64]4294967295 - ((([uint64]1) -shl $hostBits) - 1) }
            $start = [uint64]($u -band $mask)
            $end = [uint64]($start -bor ([uint64]4294967295 - $mask))
            $entries.Add([PSCustomObject]@{ Kind='cidr'; Display=("{0}/{1}" -f $ip, $prefix); Start=$start; End=$end; Comment=$currentComment; Group=$currentGroup })
            $work = $work.Replace($m.Value, ' ')
        }
        # диапазон
        foreach ($m in $script:RxRange.Matches($work)) {
            $ip1 = $m.Groups[1].Value
            $ip2 = $m.Groups[2].Value
            $u1 = Convert-Ipv4ToUInt64 $ip1
            $u2 = Convert-Ipv4ToUInt64 $ip2
            if ($null -eq $u1 -or $null -eq $u2) { continue }
            if ($u1 -gt $u2) { $t = $u1; $u1 = $u2; $u2 = $t; $ip1, $ip2 = $ip2, $ip1 }
            $entries.Add([PSCustomObject]@{ Kind='range'; Display=("{0}-{1}" -f $ip1, $ip2); Start=[uint64]$u1; End=[uint64]$u2; Comment=$currentComment; Group=$currentGroup })
            $work = $work.Replace($m.Value, ' ')
        }
        # точные IP
        foreach ($m in $script:RxIpv4.Matches($work)) {
            $ip = $m.Groups[1].Value
            $u = Convert-Ipv4ToUInt64 $ip
            if ($null -eq $u) { continue }
            $entries.Add([PSCustomObject]@{ Kind='exact'; Display=$ip; Start=[uint64]$u; End=[uint64]$u; Comment=$currentComment; Group=$currentGroup })
        }
    }

    # Блоки (уникальные комментарий+группа) для эвристики возможных совпадений групп
    $blocks = New-Object 'System.Collections.Generic.List[object]'
    $blockIndex = @{}
    foreach ($e in $entries) {
        $key = ([string]$e.Comment) + '||' + ([string]$e.Group)
        if (-not $blockIndex.ContainsKey($key)) {
            $tokens = Get-NameTokens (([string]$e.Comment) + ' ' + ([string]$e.Group))
            $b = [PSCustomObject]@{
                Comment = [string]$e.Comment
                Group = [string]$e.Group
                IPs = New-Object 'System.Collections.Generic.List[string]'
                Tokens = $tokens
            }
            $blockIndex[$key] = $b
            $blocks.Add($b)
        }
        $b = $blockIndex[$key]
        if (-not ($b.IPs -contains $e.Display)) { $b.IPs.Add($e.Display) }
    }
    return [PSCustomObject]@{ Entries = $entries.ToArray(); Blocks = $blocks.ToArray() }
}

# ---------------------------------------------------------------------------
# Разбор HTML-таблиц
# ---------------------------------------------------------------------------

function Get-TableRows {
    param([string]$TableHtml)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($tr in $script:RxTr.Matches($TableHtml)) {
        $cells = New-Object 'System.Collections.Generic.List[string]'
        foreach ($td in $script:RxTd.Matches($tr.Groups[1].Value)) {
            $cells.Add((Convert-CellText $td.Groups[1].Value))
        }
        if ($cells.Count -gt 0) { $rows.Add([PSCustomObject]@{ Cells = $cells.ToArray() }) }
    }
    return $rows.ToArray()
}

<#
    Сопоставляет заголовки столбцов с ролями. Возвращает хэш-таблицу:
    Source, Destination, Action, Service, RuleNumber, RuleName, Track, HitCount, Time (индексы).
#>
function Get-ColumnMap {
    param([string[]]$Cells)
    $map = @{}
    if ($null -eq $Cells) { return $map }
    for ($i = 0; $i -lt $Cells.Count; $i++) {
        $h = ($Cells[$i] -replace '\s+', ' ').Trim().ToLowerInvariant()
        if (-not $h) { continue }
        $n = ($h -replace '[\s_\-/\\#№\.]+', '')
        if (-not $map.ContainsKey('RuleNumber')) {
            if ($n -in @('no','num','number','id','rulenum','rulenumber','ruleid','ruleno','номер','номерправила','правило') -or $h -match '^rule\s*(#|no\.?|num|number|id)\b' -or $n -eq 'rule') {
                $map['RuleNumber'] = $i; continue
            }
        }
        if (-not $map.ContainsKey('RuleName')) {
            if ($n -match 'name' -or $n -in @('rule','имя','название','правило')) { $map['RuleName'] = $i; continue }
        }
        if (-not $map.ContainsKey('Source')) {
            if ($n -match 'source|src|источник|from') { $map['Source'] = $i; continue }
        }
        if (-not $map.ContainsKey('Destination')) {
            if ($n -match 'destination|dest|dst|назнач|to$') { $map['Destination'] = $i; continue }
        }
        if (-not $map.ContainsKey('Service')) {
            if ($n -match 'service|сервис|порт|port|application') { $map['Service'] = $i; continue }
        }
        if (-not $map.ContainsKey('Action')) {
            if ($n -match 'action|действие|verdict|disposition') { $map['Action'] = $i; continue }
        }
        if (-not $map.ContainsKey('Track')) {
            if ($n -match 'track|logging|логир' -or $n -eq 'log') { $map['Track'] = $i; continue }
        }
        if (-not $map.ContainsKey('HitCount')) {
            if ($n -match 'hit|срабат') { $map['HitCount'] = $i; continue }
        }
        if (-not $map.ContainsKey('Time')) {
            if ($n -match 'time|date|modified|changed|updated|created|lastmod|изменен|дата|время|обновлен') { $map['Time'] = $i; continue }
        }
    }
    return $map
}

function Get-CellByMap {
    param([string[]]$Cells, [hashtable]$Map, [string]$Key)
    if (-not $Map.ContainsKey($Key)) { return '' }
    $idx = [int]$Map[$Key]
    if ($idx -lt 0 -or $idx -ge $Cells.Count) { return '' }
    return [string]$Cells[$idx]
}

function Convert-ToDateValue {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $t = $Value.Trim()
    if ($t -match '^\d{10}$') {
        try { return [DateTimeOffset]::FromUnixTimeSeconds([long]$t).LocalDateTime } catch { return $null }
    }
    if ($t -match '^\d{13}$') {
        try { return [DateTimeOffset]::FromUnixTimeMilliseconds([long]$t).LocalDateTime } catch { return $null }
    }
    $formats = @(
        'dd.MM.yyyy HH:mm:ss','dd.MM.yyyy HH:mm','dd.MM.yyyy','d.M.yyyy H:mm:ss','d.M.yyyy H:mm','d.M.yyyy',
        'yyyy-MM-dd HH:mm:ss','yyyy-MM-ddTHH:mm:ss','yyyy-MM-ddTHH:mm:ssZ','yyyy-MM-dd HH:mm','yyyy-MM-dd',
        'MM/dd/yyyy HH:mm:ss','MM/dd/yyyy','dd/MM/yyyy','dd.MM.yy','yyyy/MM/dd HH:mm:ss','yyyy/MM/dd'
    )
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($t, $formats, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$d)) { return $d }
    if ([datetime]::TryParse($t, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$d)) { return $d }
    if ([datetime]::TryParse($t, [System.Globalization.CultureInfo]::CurrentCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$d)) { return $d }
    return $null
}

# ---------------------------------------------------------------------------
# Проверки сервисов, источников/назначений
# ---------------------------------------------------------------------------

function Test-ServiceHasPort {
    param([string]$Service, [int]$Port)
    if ([string]::IsNullOrWhiteSpace($Service)) { return $false }
    return [regex]::IsMatch($Service, ('(?<![A-Za-zА-Яа-я\d.])' + [string]$Port + '(?![A-Za-zА-Яа-я\d.])'))
}

function Get-RemoteAccessServices {
    param([string]$Service)
    $hits = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Service)) { return @() }
    if (Test-ServiceHasPort -Service $Service -Port 22) { $hits.Add('SSH(22)') }
    if (Test-ServiceHasPort -Service $Service -Port 23) { $hits.Add('Telnet(23)') }
    if (Test-ServiceHasPort -Service $Service -Port 5900) { $hits.Add('VNC(5900)') }
    if (Test-ServiceHasPort -Service $Service -Port 5985) { $hits.Add('WinRM(5985)') }
    if (Test-ServiceHasPort -Service $Service -Port 5986) { $hits.Add('WinRM(5986)') }
    if (Test-ServiceHasPort -Service $Service -Port 445) { $hits.Add('SMB(445)') }
    $low = $Service.ToLowerInvariant()
    if ($low -match '\bssh\b') { $hits.Add('SSH') }
    if ($low -match '\btelnet\b') { $hits.Add('Telnet') }
    if ($low -match '\bvnc\b') { $hits.Add('VNC') }
    if ($low -match '\bwinrm\b') { $hits.Add('WinRM') }
    if ($low -match '\bsmb\b|\bcifs\b') { $hits.Add('SMB') }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($h in $hits) { if ($seen.Add($h)) { $out.Add($h) } }
    return $out.ToArray()
}

function Test-RdpService {
    param([string]$Service)
    if ([string]::IsNullOrWhiteSpace($Service)) { return $false }
    if (Test-ServiceHasPort -Service $Service -Port 3389) { return $true }
    $low = $Service.ToLowerInvariant()
    if ($low -match '\brdp\b|remote\s+desktop|ms-wbt-server|terminal\s+services|терминал') { return $true }
    return $false
}

function Test-SinglePortRestricted {
    param([string]$Service)
    if ([string]::IsNullOrWhiteSpace($Service)) { return $false }
    if (Test-AnyValue $Service) { return $false }
    $s = ($Service -replace '\s+', ' ').Trim()
    if ($s -match '\d+\s*[-–—:]\s*\d+') { return $false }
    $ports = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $script:RxPort.Matches($s)) {
        $p = 0
        if ([int]::TryParse($m.Groups[1].Value, [ref]$p) -and $p -ge 1 -and $p -le 65535) { $ports.Add($p) }
    }
    $unique = @($ports | Select-Object -Unique)
    if ($unique.Count -eq 1) { return $true }
    if ($unique.Count -eq 0) {
        $one = $s.Trim()
        if ($one -match '^[A-Za-zА-Яа-я0-9_.\-]+$') {
            $low = $one.ToLowerInvariant()
            if ($low -in @('tcp','udp','icmp','icmpv6','ip','ipv4','ipv6','gre','esp','ah','sctp')) { return $false }
            return $true
        }
    }
    return $false
}

function Test-ExternalSource {
    param([string]$Value, [object[]]$ExactIps, [object[]]$Networks, [object[]]$IpEntries)
    if (Test-AnyValue $Value) { return $true }
    $s = ($Value -replace '\s+', ' ').Trim().ToLowerInvariant()
    if ($s -match '(^|[\s,;])(external|internet|untrust|outside|public|wan|внешн[а-я]*|интернет)($|[\s,;])') { return $true }
    foreach ($ip in $ExactIps) {
        if (Test-PrivateUInt64 $ip.Start) { continue }
        if (Test-IpInEntries -Ip $ip.Start -Entries $IpEntries) { continue }
        return $true
    }
    foreach ($net in $Networks) {
        if ((Test-PrivateUInt64 $net.Start) -and (Test-PrivateUInt64 $net.End)) { continue }
        if (Test-NetworkCoveredByEntries -Net $net -Entries $IpEntries) { continue }
        return $true
    }
    return $false
}

function Test-CandidateMatchesBlock {
    param([string]$Candidate, [object]$Block)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    $cand = $Candidate.Trim()
    if ($Block.Group -and $cand.Equals($Block.Group, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    $tokens = Get-NameTokens $cand
    if ($Block.Group) {
        if ($tokens.Contains($Block.Group.ToLowerInvariant())) { return $true }
        foreach ($gt in (Get-NameTokens $Block.Group)) {
            if ($tokens.Contains($gt)) { return $true }
        }
    }
    foreach ($t in $tokens) {
        if ($Block.Tokens.Contains($t)) { return $true }
    }
    return $false
}

function Test-InternalDestination {
    param([string]$Value, [object[]]$ExactIps, [object[]]$Networks, [object[]]$IpEntries, [object[]]$IpBlocks)
    if (Test-AnyValue $Value) { return $false }
    $s = ($Value -replace '\s+', ' ').Trim().ToLowerInvariant()
    if ($s -match '(^|[\s,;])(lan|internal|inside|local|trust|trusted|private|corp|intranet|dmz|внутр[а-я]*|локал[а-я]*|довер[а-я]*)($|[\s,;])') { return $true }
    $anyAddress = $false
    foreach ($ip in $ExactIps) {
        $anyAddress = $true
        if (-not (Test-PrivateUInt64 $ip.Start) -and -not (Test-IpInEntries -Ip $ip.Start -Entries $IpEntries)) { return $false }
    }
    foreach ($net in $Networks) {
        $anyAddress = $true
        if (-not ((Test-PrivateUInt64 $net.Start) -and (Test-PrivateUInt64 $net.End))) {
            if (-not (Test-NetworkCoveredByEntries -Net $net -Entries $IpEntries)) { return $false }
        }
    }
    if ($anyAddress) { return $true }
    # если в назначении указана группа из ip.txt — считаем внутренней (эвристика)
    foreach ($cand in (Get-CellNameCandidates $Value)) {
        foreach ($b in $IpBlocks) {
            if (Test-CandidateMatchesBlock -Candidate $cand -Block $b) { return $true }
        }
    }
    return $false
}

# ---------------------------------------------------------------------------
# Сопоставление правил с ip.txt и поиск возможных групп
# ---------------------------------------------------------------------------

function Set-RuleIpMatches {
    param([object]$Rule, [object[]]$IpEntries)
    $matched = [ordered]@{}
    $types = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rip in $Rule.ExactIps) {
        foreach ($e in $IpEntries) {
            if ($rip.Start -ge $e.Start -and $rip.Start -le $e.End) {
                $comment = $e.Comment
                if ([string]::IsNullOrWhiteSpace($comment)) { $comment = '(без комментария)' }
                $key = $rip.Display + '|' + $comment
                if (-not $matched.Contains($key)) { $matched[$key] = [PSCustomObject]@{ IP=$rip.Display; Comment=$comment } }
                if ($e.Kind -eq 'exact') { [void]$types.Add('exact') } else { [void]$types.Add('in ' + $e.Display) }
            }
        }
    }
    foreach ($rnet in $Rule.Networks) {
        foreach ($e in $IpEntries) {
            if ($rnet.Start -le $e.End -and $e.Start -le $rnet.End) {
                $comment = $e.Comment
                if ([string]::IsNullOrWhiteSpace($comment)) { $comment = '(без комментария)' }
                $key = $e.Display + '|' + $comment
                if (-not $matched.Contains($key)) { $matched[$key] = [PSCustomObject]@{ IP=$e.Display; Comment=$comment } }
                if ($e.Start -ge $rnet.Start -and $e.End -le $rnet.End) { [void]$types.Add('in rule ' + $rnet.Display) }
                else { [void]$types.Add('overlap ' + $rnet.Display) }
            }
        }
    }
    $pairs = New-Object 'System.Collections.Generic.List[string]'
    $ips = New-Object 'System.Collections.Generic.List[string]'
    $comments = New-Object 'System.Collections.Generic.List[string]'
    foreach ($k in $matched.Keys) {
        $m = $matched[$k]
        $pairs.Add(("{0} — {1}" -f $m.IP, $m.Comment))
        if (-not $ips.Contains($m.IP)) { $ips.Add($m.IP) }
        if (-not $comments.Contains($m.Comment)) { $comments.Add($m.Comment) }
    }
    $Rule.MatchedIPComment = ($pairs -join '; ')
    $Rule.MatchedIPs = ($ips -join ', ')
    $Rule.MatchedComments = ($comments -join ' | ')
    $Rule.MatchTypes = ($types -join ', ')
}

function Find-GroupMatchesForRule {
    param([object]$Rule, [object[]]$IpBlocks)
    $cands = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in (Get-CellNameCandidates $Rule.Source)) { $cands.Add($c) }
    foreach ($c in (Get-CellNameCandidates $Rule.Destination)) { $cands.Add($c) }
    if ($cands.Count -eq 0 -or $IpBlocks.Count -eq 0) { return @() }
    $found = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cand in $cands) {
        foreach ($b in $IpBlocks) {
            if (Test-CandidateMatchesBlock -Candidate $cand -Block $b) {
                $key = $cand + '|' + $b.Comment
                if ($seen.Add($key)) { $found.Add([PSCustomObject]@{ Candidate=$cand; Block=$b }) }
            }
        }
    }
    return $found.ToArray()
}

function Find-BrokenReferencesForRule {
    param([object]$Rule, [object]$Known)
    if (-not $Known.HasObjects) { return @() }
    $unknown = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cell in @($Rule.Source, $Rule.Destination, $Rule.Service)) {
        foreach ($cand in (Get-CellNameCandidates $cell)) {
            if ($script:BuiltinNames.Contains($cand)) { continue }
            if ($Known.Names.Contains($cand)) { continue }
            if ($Known.Tokens.Contains($cand)) { continue }
            if ($seen.Add($cand)) { $unknown.Add($cand) }
        }
    }
    return $unknown.ToArray()
}

# ---------------------------------------------------------------------------
# Добавление находки
# ---------------------------------------------------------------------------

function Add-Finding {
    param([object]$Rule, [string]$Type, [string]$Details)
    $script:Findings.Add([PSCustomObject]@{
        RuleNumber       = [string]$Rule.RuleNumber
        RuleName         = [string]$Rule.RuleName
        Source           = [string]$Rule.Source
        Destination      = [string]$Rule.Destination
        Service          = [string]$Rule.Service
        Action           = [string]$Rule.ActionRaw
        FindingType      = $Type
        Details          = $Details
        MatchedIPComment = [string]$Rule.MatchedIPComment
    })
}

# ---------------------------------------------------------------------------
# Вывод: HTML / PDF / Excel / CSV
# ---------------------------------------------------------------------------

function HtmlEnc {
    param([string]$s)
    if ($null -eq $s) { return '' }
    try { return [System.Net.WebUtility]::HtmlEncode($s) }
    catch {
        try { Add-Type -AssemblyName System.Web -ErrorAction Stop; return [System.Web.HttpUtility]::HtmlEncode($s) }
        catch { return ($s -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;') }
    }
}

function New-ReportHtml {
    param(
        [string]$Title,
        [object[]]$SummaryRows,
        [object[]]$Findings,
        [object[]]$IpMatches,
        [hashtable]$Meta
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="ru"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<meta http-equiv="Content-Type" content="text/html; charset=utf-8">')
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine('@page { size: A4 landscape; margin: 10mm; }')
    [void]$sb.AppendLine('body { font-family: "Segoe UI", Arial, sans-serif; font-size: 9pt; color: #111; margin: 0; }')
    [void]$sb.AppendLine('h1 { font-size: 16pt; color: #1F4E79; margin: 0 0 6pt 0; }')
    [void]$sb.AppendLine('h2 { font-size: 12pt; color: #1F4E79; margin: 14pt 0 4pt 0; page-break-after: avoid; }')
    [void]$sb.AppendLine('.meta { font-size: 8.5pt; color: #444; margin-bottom: 6pt; }')
    [void]$sb.AppendLine('.note { font-size: 8pt; color: #555; margin: 4pt 0 8pt 0; }')
    [void]$sb.AppendLine('table { border-collapse: collapse; width: 100%; table-layout: fixed; }')
    [void]$sb.AppendLine('th { background: #1F4E79; color: #fff; border: 1px solid #5b7fa5; padding: 3pt; text-align: left; font-size: 8pt; }')
    [void]$sb.AppendLine('td { border: 1px solid #b7c4d1; padding: 3pt; vertical-align: top; font-size: 7.5pt; word-wrap: break-word; overflow-wrap: anywhere; }')
    [void]$sb.AppendLine('tr:nth-child(even) td { background: #f3f6f9; }')
    [void]$sb.AppendLine('.summary td { font-size: 8.5pt; }')
    [void]$sb.AppendLine('.summary td:first-child { width: 30%; font-weight: bold; }')
    [void]$sb.AppendLine('.summary td:nth-child(2) { width: 12%; }')
    [void]$sb.AppendLine('.bad { color: #9c1c1c; font-weight: bold; }')
    [void]$sb.AppendLine('.empty { padding: 8pt; border: 1px dashed #999; color: #555; }')
    [void]$sb.AppendLine('</style></head><body>')
    [void]$sb.AppendLine(('<h1>{0}</h1>' -f (HtmlEnc $Title)))
    [void]$sb.AppendLine('<div class="meta">')
    foreach ($k in @('Дата','HTML','ip.txt','Правил','Находок','Правил с IP-совпадениями')) {
        if ($Meta.ContainsKey($k)) { [void]$sb.AppendLine(('<b>{0}:</b> {1}<br>' -f (HtmlEnc $k), (HtmlEnc ([string]$Meta[$k])))) }
    }
    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine('<div class="note">Эвристики: SHADOWED — правило Accept после более раннего Any/Any/Any Accept; UNREACHABLE — Accept после Any/Any/Any Deny; OLD_RULE — дата изменения старше 2 лет; BROKEN_OBJECT_REFERENCE — только при наличии таблиц объектов в выгрузке; POSSIBLE_GROUP_MATCH — возможное совпадение по имени группы/комментарию в ip.txt (не точное). Отчёт не заменяет ручной анализ.</div>')

    [void]$sb.AppendLine('<h2>Summary</h2>')
    [void]$sb.AppendLine('<table class="summary"><tr><th>Metric</th><th>Value</th><th>Description</th></tr>')
    foreach ($r in $SummaryRows) {
        $cls = ''
        if ([string]$r.Metric -in @('TOTAL_FINDINGS','RDP_ANY_TO_ANY','RDP_EXTERNAL_TO_INTERNAL','PERMISSIVE_ANY','UNREACHABLE')) { $cls = ' class="bad"' }
        [void]$sb.AppendLine(('<tr{0}><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f $cls, (HtmlEnc ([string]$r.Metric)), (HtmlEnc ([string]$r.Value)), (HtmlEnc ([string]$r.Description))))
    }
    [void]$sb.AppendLine('</table>')

    [void]$sb.AppendLine('<h2>Findings</h2>')
    if ($Findings.Count -eq 0) {
        [void]$sb.AppendLine('<div class="empty">Находок нет.</div>')
    } else {
        [void]$sb.AppendLine('<table><tr><th>RuleNumber</th><th>RuleName</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>FindingType</th><th>Details</th><th>MatchedIPComment</th></tr>')
        foreach ($r in $Findings) {
            [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td></tr>' -f `
                (HtmlEnc ([string]$r.RuleNumber)), (HtmlEnc ([string]$r.RuleName)), (HtmlEnc ([string]$r.Source)), (HtmlEnc ([string]$r.Destination)), `
                (HtmlEnc ([string]$r.Service)), (HtmlEnc ([string]$r.Action)), (HtmlEnc ([string]$r.FindingType)), (HtmlEnc ([string]$r.Details)), (HtmlEnc ([string]$r.MatchedIPComment))))
        }
        [void]$sb.AppendLine('</table>')
    }

    [void]$sb.AppendLine('<h2>IP_Matches</h2>')
    if ($IpMatches.Count -eq 0) {
        [void]$sb.AppendLine('<div class="empty">Совпадений с IP из ip.txt нет.</div>')
    } else {
        [void]$sb.AppendLine('<table><tr><th>RuleNumber</th><th>RuleName</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>MatchedIP</th><th>Comment</th><th>MatchType</th></tr>')
        foreach ($r in $IpMatches) {
            [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td></tr>' -f `
                (HtmlEnc ([string]$r.RuleNumber)), (HtmlEnc ([string]$r.RuleName)), (HtmlEnc ([string]$r.Source)), (HtmlEnc ([string]$r.Destination)), `
                (HtmlEnc ([string]$r.Service)), (HtmlEnc ([string]$r.Action)), (HtmlEnc ([string]$r.MatchedIP)), (HtmlEnc ([string]$r.Comment)), (HtmlEnc ([string]$r.MatchType))))
        }
        [void]$sb.AppendLine('</table>')
    }
    [void]$sb.AppendLine('</body></html>')
    return $sb.ToString()
}

function Convert-HtmlToPdfWithWord {
    param([string]$HtmlFile, [string]$PdfFile)
    $word = $null
    $doc = $null
    try {
        $word = New-Object -ComObject Word.Application
        $word.Visible = $false
        $word.DisplayAlerts = 0
        try { $word.AutomationSecurity = 3 } catch { }
        $doc = $word.Documents.Open($HtmlFile, $false, $true, $false)
        try {
            $doc.PageSetup.Orientation = 1   # wdOrientLandscape
            $doc.PageSetup.PaperSize = 7     # wdPaperA4
            $doc.PageSetup.TopMargin = 28.35
            $doc.PageSetup.BottomMargin = 28.35
            $doc.PageSetup.LeftMargin = 28.35
            $doc.PageSetup.RightMargin = 28.35
        } catch { }
        $doc.ExportAsFixedFormat($PdfFile, 17)  # wdExportFormatPDF
        $doc.Close($false)
        $doc = $null
        $word.Quit()
        $word = $null
    } catch {
        throw
    } finally {
        if ($null -ne $doc) { try { $doc.Close($false) } catch { } }
        if ($null -ne $word) { try { $word.Quit() } catch { } }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    if (-not (Test-Path -LiteralPath $PdfFile)) { throw "Word не создал PDF: $PdfFile" }
    if ((Get-Item -LiteralPath $PdfFile).Length -lt 100) { throw "PDF получился пустым: $PdfFile" }
}

function ConvertTo-DataTable {
    param([object[]]$Rows, [string[]]$Columns)
    $dt = New-Object System.Data.DataTable
    $strType = [System.Type]::GetType('System.String')
    foreach ($c in $Columns) { [void]$dt.Columns.Add([string]$c, $strType) }
    if ($null -ne $Rows) {
        foreach ($r in $Rows) {
            $dr = $dt.NewRow()
            foreach ($c in $Columns) {
                $v = ''
                try { $v = [string]$r.$c } catch { $v = '' }
                $dr[$c] = $v
            }
            $dt.Rows.Add($dr)
        }
    }
    return $dt
}

function Export-XlsxWithImportExcel {
    param([string]$Path, [object[]]$Summary, [object[]]$Findings, [object[]]$IpMatches)
    Import-Module ImportExcel -ErrorAction Stop
    if (-not (Get-Command Export-Excel -ErrorAction SilentlyContinue)) { throw 'Модуль ImportExcel не установлен (нет Export-Excel).' }
    $dtSummary = ConvertTo-DataTable -Rows $Summary -Columns @('Metric','Value','Description')
    $dtFindings = ConvertTo-DataTable -Rows $Findings -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','FindingType','Details','MatchedIPComment')
    $dtIp = ConvertTo-DataTable -Rows $IpMatches -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','MatchedIP','Comment','MatchType')
    $pkg = Export-Excel -Path $Path -WorksheetName 'Summary' -InputObject $dtSummary -AutoSize -BoldTopRow -FreezeTopRow -ClearSheet -PassThru
    Export-Excel -ExcelPackage $pkg -WorksheetName 'Findings' -InputObject $dtFindings -AutoSize -BoldTopRow -FreezeTopRow -ClearSheet
    Export-Excel -ExcelPackage $pkg -WorksheetName 'IP_Matches' -InputObject $dtIp -AutoSize -BoldTopRow -FreezeTopRow -ClearSheet
    Close-ExcelPackage -ExcelPackage $pkg
}

function Write-ExcelSheetCom {
    param([object]$Sheet, [object[]]$Rows, [string[]]$Columns)
    $rowCount = 1
    if ($null -ne $Rows) { $rowCount += $Rows.Count }
    $arr = New-Object 'object[,]' $rowCount, $Columns.Count
    for ($c = 0; $c -lt $Columns.Count; $c++) { $arr[0, $c] = [string]$Columns[$c] }
    for ($r = 0; $r -lt ($rowCount - 1); $r++) {
        $row = $Rows[$r]
        for ($c = 0; $c -lt $Columns.Count; $c++) {
            $v = ''
            try { $v = [string]$row.($Columns[$c]) } catch { $v = '' }
            $arr[($r + 1), $c] = $v
        }
    }
    $range = $Sheet.Cells.Item(1, 1).Resize($rowCount, $Columns.Count)
    $range.Value2 = $arr
    try {
        $Sheet.Rows.Item(1).Font.Bold = $true
        $Sheet.Columns.AutoFit() | Out-Null
    } catch { }
}

function Export-XlsxWithExcelCom {
    param([string]$Path, [object[]]$Summary, [object[]]$Findings, [object[]]$IpMatches)
    $excel = $null
    $wb = $null
    try {
        $excel = New-Object -ComObject Excel.Application
        $excel.Visible = $false
        $excel.DisplayAlerts = $false
        try { $excel.AutomationSecurity = 3 } catch { }
        $wb = $excel.Workbooks.Add()
        $ws = $wb.Worksheets.Item(1)
        $ws.Name = 'Summary'
        Write-ExcelSheetCom -Sheet $ws -Rows $Summary -Columns @('Metric','Value','Description')
        $ws2 = $wb.Worksheets.Add([System.Reflection.Missing]::Value, $wb.Worksheets.Item($wb.Worksheets.Count))
        $ws2.Name = 'Findings'
        Write-ExcelSheetCom -Sheet $ws2 -Rows $Findings -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','FindingType','Details','MatchedIPComment')
        $ws3 = $wb.Worksheets.Add([System.Reflection.Missing]::Value, $wb.Worksheets.Item($wb.Worksheets.Count))
        $ws3.Name = 'IP_Matches'
        Write-ExcelSheetCom -Sheet $ws3 -Rows $IpMatches -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','MatchedIP','Comment','MatchType')
        $wb.SaveAs($Path, 51)  # xlOpenXMLWorkbook
        $wb.Close($false)
        $wb = $null
        $excel.Quit()
        $excel = $null
    } catch {
        throw
    } finally {
        if ($null -ne $wb) { try { $wb.Close($false) } catch { } }
        if ($null -ne $excel) { try { $excel.Quit() } catch { } }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    if (-not (Test-Path -LiteralPath $Path)) { throw "Excel не создал файл: $Path" }
}

function Quote-CsvValue {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    $v = [string]$Value
    if ($v -match '[;"\r\n]') { return '"' + ($v -replace '"', '""') + '"' }
    return $v
}

function Write-CsvFile {
    param([string]$Path, [object[]]$Rows, [string[]]$Columns)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine((($Columns | ForEach-Object { Quote-CsvValue $_ }) -join ';'))
    if ($null -ne $Rows) {
        foreach ($r in $Rows) {
            $vals = New-Object 'System.Collections.Generic.List[string]'
            foreach ($c in $Columns) {
                $v = ''
                try { $v = [string]$r.$c } catch { $v = '' }
                $vals.Add((Quote-CsvValue $v))
            }
            [void]$sb.AppendLine(($vals -join ';'))
        }
    }
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), $utf8Bom)
}

# ---------------------------------------------------------------------------
# Основной сценарий
# ---------------------------------------------------------------------------

try {
    if (-not $HtmlPath)  { $HtmlPath  = Join-Path $PSScriptRoot 'policy.html' }
    if (-not $IpFilePath) { $IpFilePath = Join-Path $PSScriptRoot 'ip.txt' }
    if (-not $OutputBase) { $OutputBase = Join-Path $PSScriptRoot 'policy-audit-report' }

    $HtmlFull = [System.IO.Path]::GetFullPath($HtmlPath)
    $IpFull   = [System.IO.Path]::GetFullPath($IpFilePath)
    $OutBase  = [System.IO.Path]::GetFullPath($OutputBase)
    $outDir = Split-Path -Parent $OutBase
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }

    Write-Host "Чтение ip.txt: $IpFull"
    $ipData = Read-IpFile -Path $IpFull
    $ipEntries = @($ipData.Entries)
    $ipBlocks  = @($ipData.Blocks)
    Write-Host ("Записей IP в ip.txt: {0}; комментариев/блоков: {1}" -f $ipEntries.Count, $ipBlocks.Count)

    $maxBytes = [long]$MaxHtmlSizeMB * 1MB
    Write-Host "Чтение HTML: $HtmlFull"
    $html = Read-TextFileAuto -Path $HtmlFull -MaxBytes $maxBytes
    if ([string]::IsNullOrWhiteSpace($html)) { throw "HTML-файл пуст: $HtmlFull" }
    $htmlSizeMB = (Get-Item -LiteralPath $HtmlFull).Length / 1MB
    if ($htmlSizeMB -gt 50) { Write-Warning ("HTML больше 50 МБ ({0:N1} МБ) — разбор может занять время." -f $htmlSizeMB) }

    Write-Host 'Подготовка HTML и поиск таблиц...'
    $clean = $script:RxScriptStyle.Replace($html, ' ')
    $clean = $script:RxComment.Replace($clean, ' ')

    $tableMatches = $script:RxTable.Matches($clean)
    if ($tableMatches.Count -eq 0) { throw "В HTML не найдено ни одной таблицы <table>. Проверьте формат выгрузки." }

    $ruleCandidates = New-Object 'System.Collections.Generic.List[object]'
    $otherTables = New-Object 'System.Collections.Generic.List[object]'
    $tableNo = 0
    foreach ($tm in $tableMatches) {
        $tableNo++
        $attrs = $tm.Groups[1].Value
        $bodyHtml = $tm.Groups[2].Value
        $rows = @(Get-TableRows -TableHtml $bodyHtml)
        if ($rows.Count -lt 1) { continue }
        $headerIdx = -1
        $map = $null
        $scan = [Math]::Min($rows.Count, 6)
        for ($ri = 0; $ri -lt $scan; $ri++) {
            $m = Get-ColumnMap -Cells $rows[$ri].Cells
            if ($m.ContainsKey('Source') -and $m.ContainsKey('Destination') -and $m.ContainsKey('Action')) {
                $headerIdx = $ri; $map = $m; break
            }
        }
        $tbl = [PSCustomObject]@{ TableNo=$tableNo; Attrs=$attrs; Rows=$rows; HeaderIndex=$headerIdx; Map=$map }
        if ($headerIdx -ge 0) { $ruleCandidates.Add($tbl) } else { $otherTables.Add($tbl) }
    }

    if ($ruleCandidates.Count -eq 0) {
        throw "Не найдена таблица правил с заголовками SOURCE, DESTINATION и ACTION. Проверьте, что HTML содержит таблицу правил."
    }

    $rulesTable = $null
    foreach ($c in $ruleCandidates) {
        if ($c.Attrs -match '(?i)(id|class)\s*=\s*["''][^"'']*(rules|rulesTable|policy|policies|rulelist|rule-list)[^"'']*["'']') { $rulesTable = $c; break }
    }
    if ($null -eq $rulesTable) { $rulesTable = $ruleCandidates[0] }
    if ($ruleCandidates.Count -gt 1) {
        $script:Warnings.Add(("Найдено несколько таблиц с заголовками правил ({0}); выбрана таблица #{1}." -f $ruleCandidates.Count, $rulesTable.TableNo))
    }

    $map = $rulesTable.Map
    $script:HasTrackColumn = $map.ContainsKey('Track')
    $script:HasHitColumn = $map.ContainsKey('HitCount')
    $script:HasTimeColumn = $map.ContainsKey('Time')
    if (-not $script:HasTrackColumn) { $script:Warnings.Add('Столбец TRACK/LOG не найден — NO_LOGGING не проверяется.') }
    if (-not $script:HasHitColumn)  { $script:Warnings.Add('Столбец hit count не найден — UNUSED_ZERO_HIT не проверяется.') }
    if (-not $script:HasTimeColumn) { $script:Warnings.Add('Столбец TIME/даты не найден — OLD_RULE не проверяется.') }

    # Правила
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $headerRow = $rulesTable.Rows[$rulesTable.HeaderIndex]
    $rows = $rulesTable.Rows
    $order = 0
    for ($ri = $rulesTable.HeaderIndex + 1; $ri -lt $rows.Count; $ri++) {
        $cells = $rows[$ri].Cells
        if ($null -eq $cells -or $cells.Count -lt 3) { continue }
        # пропустить повтор строки заголовка
        $isRepeatHeader = $false
        if ($cells.Count -eq $headerRow.Cells.Count) {
            $same = $true
            for ($ci = 0; $ci -lt $cells.Count; $ci++) {
                if ((Normalize-Value $cells[$ci]) -ne (Normalize-Value $headerRow.Cells[$ci])) { $same = $false; break }
            }
            $isRepeatHeader = $same
        }
        if ($isRepeatHeader) { continue }
        $src = Get-CellByMap $cells $map 'Source'
        $dst = Get-CellByMap $cells $map 'Destination'
        $svc = Get-CellByMap $cells $map 'Service'
        $act = Get-CellByMap $cells $map 'Action'
        if ([string]::IsNullOrWhiteSpace($src) -and [string]::IsNullOrWhiteSpace($dst) -and [string]::IsNullOrWhiteSpace($svc) -and [string]::IsNullOrWhiteSpace($act)) { continue }
        $order++
        $rnum = Get-CellByMap $cells $map 'RuleNumber'
        if ([string]::IsNullOrWhiteSpace($rnum)) { $rnum = [string]$order }
        $rname = Get-CellByMap $cells $map 'RuleName'
        if ([string]::IsNullOrWhiteSpace($rname)) { $rname = 'Rule #' + $rnum }
        $actLow = ($act -replace '\s+', ' ').Trim().ToLowerInvariant()
        $action = 'Other'
        if ($actLow -match '^(accept|allow|permit|pass|разреш\w*)') { $action = 'Accept' }
        elseif ($actLow -match '^(drop|deny|block|reject|discard|запрет\w*)') { $action = 'Deny' }
        $track = Get-CellByMap $cells $map 'Track'
        $hitRaw = Get-CellByMap $cells $map 'HitCount'
        $hit = $null
        if ($script:HasHitColumn -and -not [string]::IsNullOrWhiteSpace($hitRaw)) {
            $numText = ($hitRaw -replace '[\s\u00A0,]', '')
            $hv = 0
            if ([int]::TryParse($numText, [ref]$hv)) { $hit = $hv }
        }
        $timeRaw = Get-CellByMap $cells $map 'Time'
        $timeVal = $null
        if ($script:HasTimeColumn -and -not [string]::IsNullOrWhiteSpace($timeRaw)) { $timeVal = Convert-ToDateValue $timeRaw }
        $rules.Add([PSCustomObject]@{
            Index = $order
            RuleNumber = $rnum
            RuleName = $rname
            Source = $src
            Destination = $dst
            Service = $svc
            ActionRaw = $act
            Action = $action
            Track = $track
            HitCountRaw = $hitRaw
            HitCount = $hit
            TimeRaw = $timeRaw
            Time = $timeVal
            ExactIps = @()
            Networks = @()
            MatchedIPComment = ''
            MatchedIPs = ''
            MatchedComments = ''
            MatchTypes = ''
            DupKey = ''
        })
    }
    Write-Host ("Всего правил: {0}" -f $rules.Count)
    if ($rules.Count -eq 0) { throw 'В таблице правил не найдено ни одной строки правила.' }

    # Извлечение IP/CIDR/диапазонов из каждого правила
    foreach ($r in $rules) {
        $exact = @(); $nets = @()
        foreach ($cell in @($r.Source, $r.Destination, $r.Service)) {
            $exact += @(Get-ExactIpObjects $cell)
            $nets  += @(Get-NetworkObjects $cell)
        }
        $seenExact = @{}
        $exactOut = New-Object 'System.Collections.Generic.List[object]'
        foreach ($x in $exact) { if (-not $seenExact.ContainsKey($x.Display)) { $seenExact[$x.Display] = $true; $exactOut.Add($x) } }
        $seenNet = @{}
        $netOut = New-Object 'System.Collections.Generic.List[object]'
        foreach ($x in $nets) { if (-not $seenNet.ContainsKey($x.Display)) { $seenNet[$x.Display] = $true; $netOut.Add($x) } }
        $r.ExactIps = $exactOut.ToArray()
        $r.Networks = $netOut.ToArray()
    }

    # Таблицы объектов (если есть) и известные имена/токены
    $knownNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $knownTokens = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ot in $otherTables) {
        $otRows = $ot.Rows
        if ($otRows.Count -lt 1) { continue }
        $first = $otRows[0].Cells
        $headers = @($first | ForEach-Object { ($_ -replace '\s+', ' ').Trim().ToLowerInvariant() })
        $nameIdx = -1
        for ($hi = 0; $hi -lt $headers.Count; $hi++) {
            if ($headers[$hi] -match '^(name|object|object name|имя|объект|название)$' -or $headers[$hi] -match '\bname\b|имя|название') { $nameIdx = $hi; break }
        }
        $hasType = $false
        foreach ($h in $headers) {
            if ($h -match '(type|тип|ip|address|адрес|value|значение|member|content|член|зона|zone|group|групп)') { $hasType = $true; break }
        }
        $attrsObj = $false
        if ($ot.Attrs -match '(?i)(id|class)\s*=\s*["''][^"'']*(object|objects|group|groups|address|addresses|service|services|zone|zones|network|networks)[^"'']*["'']') { $attrsObj = $true }
        $isObjectTable = $false
        if ($nameIdx -ge 0 -and ($hasType -or $attrsObj)) { $isObjectTable = $true }
        if ($isObjectTable) { $script:ObjectTablesFound++ }
        foreach ($row in $otRows) {
            $cells = $row.Cells
            for ($ci = 0; $ci -lt $cells.Count; $ci++) {
                $val = [string]$cells[$ci]
                if ([string]::IsNullOrWhiteSpace($val)) { continue }
                $v = $val.Trim()
                if ($v.Length -ge 2 -and $v.Length -le 200) { [void]$knownNames.Add($v) }
                foreach ($m in [regex]::Matches($v.ToLowerInvariant(), '[\p{L}\p{N}][\p{L}\p{N}_\-\.]{1,}')) {
                    [void]$knownTokens.Add($m.Value)
                }
            }
            if ($isObjectTable -and $nameIdx -ge 0 -and $nameIdx -lt $cells.Count) {
                $nm = [string]$cells[$nameIdx]
                if (-not [string]::IsNullOrWhiteSpace($nm)) { [void]$knownNames.Add($nm.Trim()) }
            }
        }
    }
    $known = [PSCustomObject]@{ HasObjects = ($script:ObjectTablesFound -gt 0); Names = $knownNames; Tokens = $knownTokens }
    if (-not $known.HasObjects) { $script:Warnings.Add('Таблицы объектов в HTML не найдены — BROKEN_OBJECT_REFERENCE пропущен.') }
    else { Write-Host ("Найдено таблиц объектов: {0}" -f $script:ObjectTablesFound) }

    # Сопоставление IP, возможных групп, битых ссылок
    $ipMatchRows = New-Object 'System.Collections.Generic.List[object]'
    $processed = 0
    foreach ($r in $rules) {
        Set-RuleIpMatches -Rule $r -IpEntries $ipEntries
        if (-not [string]::IsNullOrWhiteSpace($r.MatchedIPComment)) {
            $ipMatchRows.Add([PSCustomObject]@{
                RuleNumber = [string]$r.RuleNumber
                RuleName = [string]$r.RuleName
                Source = [string]$r.Source
                Destination = [string]$r.Destination
                Service = [string]$r.Service
                Action = [string]$r.ActionRaw
                MatchedIP = [string]$r.MatchedIPs
                Comment = [string]$r.MatchedComments
                MatchType = [string]$r.MatchTypes
            })
        }
        $r | Add-Member -NotePropertyName 'GroupMatches' -NotePropertyValue @() -Force
        $r | Add-Member -NotePropertyName 'BrokenRefs' -NotePropertyValue @() -Force
        $r.GroupMatches = @(Find-GroupMatchesForRule -Rule $r -IpBlocks $ipBlocks)
        $r.BrokenRefs = @(Find-BrokenReferencesForRule -Rule $r -Known $known)
        $processed++
        if ($processed % 100 -eq 0 -or $processed -eq $rules.Count) { Write-Host ("Обработано правил: {0} / {1}" -f $processed, $rules.Count) }
    }

    # Дубликаты
    $dupMap = @{}
    foreach ($r in $rules) {
        $key = ((Normalize-Value $r.Source) + '||' + (Normalize-Value $r.Destination) + '||' + (Normalize-Value $r.Service) + '||' + (Normalize-Value $r.ActionRaw))
        $r.DupKey = $key
        if (-not $dupMap.ContainsKey($key)) { $dupMap[$key] = New-Object 'System.Collections.Generic.List[object]' }
        $dupMap[$key].Add($r)
    }

    # Проверки правил
    $anyAccept = $null
    $anyDeny = $null
    $processed = 0
    foreach ($r in $rules) {
        $processed++
        $action = $r.Action
        $srcAny = Test-AnyValue $r.Source
        $dstAny = Test-AnyValue $r.Destination
        $svcAny = Test-AnyValue $r.Service
        $tripleAny = ($srcAny -and $dstAny -and $svcAny)
        $srcExt = Test-ExternalSource -Value $r.Source -ExactIps $r.ExactIps -Networks $r.Networks -IpEntries $ipEntries
        $dstInt = Test-InternalDestination -Value $r.Destination -ExactIps $r.ExactIps -Networks $r.Networks -IpEntries $ipEntries -IpBlocks $ipBlocks

        if ($action -eq 'Accept') {
            # A. RDP / удалённый доступ
            if (Test-RdpService $r.Service) {
                $detail = ('Сервис RDP/3389 в правиле Accept: "{0}".' -f $r.Service)
                if ($srcExt -and $dstInt) { $detail += ' Источник внешний/Any, назначение внутреннее.' }
                if ($srcAny -and $dstAny) { $detail += ' Источник и назначение — Any.' }
                Add-Finding -Rule $r -Type 'RDP' -Details $detail
                if ($srcAny -and $dstAny) {
                    Add-Finding -Rule $r -Type 'RDP_ANY_TO_ANY' -Details 'RDP разрешён из Any в Any.'
                } elseif ($srcExt -and $dstInt) {
                    Add-Finding -Rule $r -Type 'RDP_EXTERNAL_TO_INTERNAL' -Details 'RDP разрешён из внешнего источника (Any/внешний диапазон) во внутреннее назначение.'
                }
            } else {
                $remoteHits = @(Get-RemoteAccessServices $r.Service)
                if ($remoteHits.Count -gt 0) {
                    $detail = ('Удалённый доступ: {0}; сервис "{1}".' -f ($remoteHits -join ', '), $r.Service)
                    Add-Finding -Rule $r -Type 'REMOTE_ACCESS' -Details $detail
                    if ($srcExt -and ($dstInt -or $dstAny)) {
                        Add-Finding -Rule $r -Type 'REMOTE_ACCESS_EXTERNAL' -Details ('Удалённый доступ ({0}) из внешнего источника в {1}.' -f ($remoteHits -join ', '), $(if ($dstAny) { 'Any' } else { 'внутреннее назначение' }))
                    }
                }
            }

            # C. Широкие правила
            if ($tripleAny) {
                Add-Finding -Rule $r -Type 'PERMISSIVE_ANY' -Details 'Правило Accept Any / Any / Any.'
            }
            if (($srcAny -or $dstAny) -and (-not (Test-SinglePortRestricted $r.Service))) {
                $which = @()
                if ($srcAny) { $which += 'SOURCE=Any' }
                if ($dstAny) { $which += 'DESTINATION=Any' }
                Add-Finding -Rule $r -Type 'TOO_WIDE' -Details ('Широкое правило Accept: {0}; сервис не ограничен одним портом: "{1}".' -f ($which -join ', '), $r.Service)
            }
            if ($script:HasTrackColumn) {
                $tr = ($r.Track -replace '\s+', ' ').Trim().ToLowerInvariant()
                if (-not $tr -or $tr -in @('none','no','off','disabled','false','-','—','–','нет','выкл','выключено')) {
                    Add-Finding -Rule $r -Type 'NO_LOGGING' -Details ('Accept-правило без логирования (TRACK="{0}").' -f $r.Track)
                }
            }
            if ($anyDeny -ne $null) {
                Add-Finding -Rule $r -Type 'UNREACHABLE' -Details ('Недостижимо: выше есть правило #{0} ({1}) Any/Any/Any {2}.' -f $anyDeny.RuleNumber, $anyDeny.RuleName, $anyDeny.ActionRaw)
            } elseif ($anyAccept -ne $null) {
                Add-Finding -Rule $r -Type 'SHADOWED' -Details ('Покрыто более ранним правилом #{0} ({1}) Any/Any/Any Accept.' -f $anyAccept.RuleNumber, $anyAccept.RuleName)
            }
        }

        # B. Устаревшие
        if ($script:HasHitColumn -and $null -ne $r.HitCount -and $r.HitCount -eq 0) {
            Add-Finding -Rule $r -Type 'UNUSED_ZERO_HIT' -Details ('Hit count = 0 (сырое значение: "{0}").' -f $r.HitCountRaw)
        }
        if ($script:HasTimeColumn -and $null -ne $r.Time) {
            $cutoff = $script:Now.AddYears(-2)
            if ($r.Time -lt $cutoff) {
                Add-Finding -Rule $r -Type 'OLD_RULE' -Details ('Последнее изменение: {0:dd.MM.yyyy} (старше 2 лет).' -f $r.Time)
            }
        }
        if ($r.BrokenRefs.Count -gt 0) {
            Add-Finding -Rule $r -Type 'BROKEN_OBJECT_REFERENCE' -Details ('Не найдены в таблицах объектов выгрузки: {0}.' -f (($r.BrokenRefs | Select-Object -Unique) -join ', '))
        }
        $dupList = $null
        if ($dupMap.ContainsKey($r.DupKey)) { $dupList = $dupMap[$r.DupKey] }
        if ($null -ne $dupList -and $dupList.Count -gt 1) {
            $others = @()
            foreach ($dr in $dupList) { if ($dr.Index -ne $r.Index) { $others += ('#' + $dr.RuleNumber) } }
            Add-Finding -Rule $r -Type 'DUPLICATE' -Details ('Дубликат правила по Source/Destination/Service/Action; также: {0}.' -f ($others -join ', '))
        }
        if ($null -ne $r.GroupMatches -and @($r.GroupMatches).Count -gt 0) {
            $details = New-Object 'System.Collections.Generic.List[string]'
            $shown = 0
            foreach ($gm in @($r.GroupMatches)) {
                if ($shown -ge 8) { $details.Add('… и ещё совпадения (см. ip.txt)'); break }
                $ips = $gm.Block.IPs.ToArray()
                $ipSample = ($ips | Select-Object -First 5) -join ', '
                if ($ips.Count -gt 5) { $ipSample += (' … всего ' + $ips.Count) }
                $grpText = ''
                if ($gm.Block.Group) { $grpText = (' (группа: ' + $gm.Block.Group + ')') }
                $details.Add(("'{0}' → комментарий в ip.txt: '{1}'{2}; IP: {3}" -f $gm.Candidate, $gm.Block.Comment, $grpText, $ipSample))
                $shown++
            }
            Add-Finding -Rule $r -Type 'POSSIBLE_GROUP_MATCH' -Details ('Возможное совпадение по имени группы/комментарию: ' + ($details -join '; ') + '.')
        }

        # Обновление состояния Any/Any/Any после правила
        if ($action -eq 'Accept' -and $tripleAny) { if ($null -eq $anyAccept) { $anyAccept = $r } }
        if ($action -eq 'Deny'   -and $tripleAny) { if ($null -eq $anyDeny)   { $anyDeny = $r } }

        if ($processed % 100 -eq 0 -or $processed -eq $rules.Count) { Write-Host ("Проанализировано правил: {0} / {1}" -f $processed, $rules.Count) }
    }

    # Сводка
    $findings = $script:Findings.ToArray()
    $ipMatchRowsArr = $ipMatchRows.ToArray()
    $typeOrder = @(
        'RDP','RDP_ANY_TO_ANY','RDP_EXTERNAL_TO_INTERNAL','REMOTE_ACCESS','REMOTE_ACCESS_EXTERNAL',
        'PERMISSIVE_ANY','TOO_WIDE','NO_LOGGING','DUPLICATE',
        'SHADOWED','UNREACHABLE','UNUSED_ZERO_HIT','BROKEN_OBJECT_REFERENCE','OLD_RULE','POSSIBLE_GROUP_MATCH'
    )
    $typeDescriptions = @{
        'RDP' = 'Правила Accept с RDP/3389'
        'RDP_ANY_TO_ANY' = 'RDP Any → Any'
        'RDP_EXTERNAL_TO_INTERNAL' = 'RDP из внешнего источника во внутреннее назначение'
        'REMOTE_ACCESS' = 'SSH/Telnet/VNC/WinRM/SMB (Accept)'
        'REMOTE_ACCESS_EXTERNAL' = 'Удалённый доступ из внешнего источника'
        'PERMISSIVE_ANY' = 'Accept Any / Any / Any'
        'TOO_WIDE' = 'Accept с Any в Source/Destination и сервисом не одним портом'
        'NO_LOGGING' = 'Accept без логирования (TRACK=None/пусто)'
        'DUPLICATE' = 'Дубликаты Source/Destination/Service/Action'
        'SHADOWED' = 'Покрыто более ранним Any/Any/Any Accept'
        'UNREACHABLE' = 'Accept после Any/Any/Any Deny'
        'UNUSED_ZERO_HIT' = 'Hit count = 0'
        'BROKEN_OBJECT_REFERENCE' = 'Имя объекта не найдено в таблицах объектов'
        'OLD_RULE' = 'Дата изменения старше 2 лет'
        'POSSIBLE_GROUP_MATCH' = 'Возможное совпадение группы с комментарием ip.txt'
    }
    $summaryRows = New-Object 'System.Collections.Generic.List[object]'
    $summaryRows.Add([PSCustomObject]@{ Metric='GENERATED_AT'; Value=$script:Now.ToString('yyyy-MM-dd HH:mm'); Description='Дата формирования отчёта' })
    $summaryRows.Add([PSCustomObject]@{ Metric='HTML_FILE'; Value=[string]$HtmlFull; Description='Путь к HTML-выгрузке' })
    $summaryRows.Add([PSCustomObject]@{ Metric='IP_FILE'; Value=[string]$IpFull; Description='Путь к ip.txt' })
    $summaryRows.Add([PSCustomObject]@{ Metric='TOTAL_RULES'; Value=[string]$rules.Count; Description='Всего правил в таблице' })
    $summaryRows.Add([PSCustomObject]@{ Metric='TOTAL_FINDINGS'; Value=[string]$findings.Count; Description='Всего находок (строк Findings)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='IP_MATCH_RULES'; Value=[string]$ipMatchRowsArr.Count; Description='Правил с IP из ip.txt' })
    $summaryRows.Add([PSCustomObject]@{ Metric='IP_FILE_ENTRIES'; Value=[string]$ipEntries.Count; Description='Записей IP в ip.txt (точные/CIDR/диапазоны)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OBJECT_TABLES_FOUND'; Value=[string]$script:ObjectTablesFound; Description='Таблиц объектов в HTML' })
    foreach ($t in $typeOrder) {
        $cnt = @($findings | Where-Object { $_.FindingType -eq $t }).Count
        $summaryRows.Add([PSCustomObject]@{ Metric=$t; Value=[string]$cnt; Description=$typeDescriptions[$t] })
    }

    $meta = @{
        'Дата' = $script:Now.ToString('dd.MM.yyyy HH:mm')
        'HTML' = $HtmlFull
        'ip.txt' = $IpFull
        'Правил' = [string]$rules.Count
        'Находок' = [string]$findings.Count
        'Правил с IP-совпадениями' = [string]$ipMatchRowsArr.Count
    }
    $reportTitle = 'Аудит правил межсетевого экрана'
    $htmlReport = New-ReportHtml -Title $reportTitle -SummaryRows $summaryRows.ToArray() -Findings $findings -IpMatches $ipMatchRowsArr -Meta $meta
    $htmlReportPath = $OutBase + '-report.html'
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($htmlReportPath, $htmlReport, $utf8Bom)
    Write-Host ("HTML-отчёт: {0}" -f $htmlReportPath)

    $anyOutput = $false
    $pdfPath = $OutBase + '.pdf'
    $xlsxPath = $OutBase + '.xlsx'
    $pdfOk = $false

    # 1) PDF через Word COM (HTML → PDF)
    if (Test-Path -LiteralPath $pdfPath) { Remove-Item -LiteralPath $pdfPath -Force -ErrorAction SilentlyContinue }
    try {
        Write-Host 'Формирую PDF через Word COM...'
        Convert-HtmlToPdfWithWord -HtmlFile $htmlReportPath -PdfFile $pdfPath
        if (Test-Path -LiteralPath $pdfPath) {
            $pdfOk = $true; $anyOutput = $true
            Write-Host ("PDF готов: {0}" -f $pdfPath) -ForegroundColor Green
        }
    } catch {
        $msg = "PDF через Word COM не создан: $($_.Exception.Message)"
        $script:Warnings.Add($msg)
        Write-Warning $msg
    }

    # 2) Excel (если PDF не удался или запрошен -AlsoExcel)
    $needExcel = (-not $pdfOk) -or $AlsoExcel
    if ($needExcel) {
        $excelOk = $false
        try {
            Write-Host 'Формирую Excel через ImportExcel (если установлен)...'
            Export-XlsxWithImportExcel -Path $xlsxPath -Summary $summaryRows.ToArray() -Findings $findings -IpMatches $ipMatchRowsArr
            if (Test-Path -LiteralPath $xlsxPath) { $excelOk = $true; $anyOutput = $true; Write-Host ("Excel готов: {0}" -f $xlsxPath) -ForegroundColor Green }
        } catch {
            $msg = "Excel через ImportExcel не создан: $($_.Exception.Message)"
            $script:Warnings.Add($msg)
            Write-Warning $msg
        }
        if (-not $excelOk) {
            try {
                if (Test-Path -LiteralPath $xlsxPath) { Remove-Item -LiteralPath $xlsxPath -Force -ErrorAction SilentlyContinue }
                Write-Host 'Формирую Excel через Excel COM...'
                Export-XlsxWithExcelCom -Path $xlsxPath -Summary $summaryRows.ToArray() -Findings $findings -IpMatches $ipMatchRowsArr
                if (Test-Path -LiteralPath $xlsxPath) { $excelOk = $true; $anyOutput = $true; Write-Host ("Excel готов: {0}" -f $xlsxPath) -ForegroundColor Green }
            } catch {
                $msg = "Excel через Excel COM не создан: $($_.Exception.Message)"
                $script:Warnings.Add($msg)
                Write-Warning $msg
            }
        }
    }

    # 3) CSV fallback (если ни PDF, ни Excel не получились)
    if (-not $anyOutput) {
        try {
            $summaryCsv = $OutBase + '-summary.csv'
            $findingsCsv = $OutBase + '-findings.csv'
            $ipCsv = $OutBase + '-ip-matches.csv'
            Write-CsvFile -Path $summaryCsv -Rows $summaryRows.ToArray() -Columns @('Metric','Value','Description')
            Write-CsvFile -Path $findingsCsv -Rows $findings -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','FindingType','Details','MatchedIPComment')
            Write-CsvFile -Path $ipCsv -Rows $ipMatchRowsArr -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','MatchedIP','Comment','MatchType')
            Write-Host ("CSV готов: {0}, {1}, {2}" -f $summaryCsv, $findingsCsv, $ipCsv) -ForegroundColor Yellow
            Write-Host ("HTML-отчёт также сохранён: {0}" -f $htmlReportPath)
            $anyOutput = $true
        } catch {
            throw "Не удалось сформировать ни PDF, ни Excel, ни CSV: $($_.Exception.Message)"
        }
    }

    if ($script:Warnings.Count -gt 0) {
        Write-Host ''
        Write-Host 'Предупреждения:' -ForegroundColor Yellow
        foreach ($w in $script:Warnings) { Write-Host (" - " + $w) -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host ("Готово. Правил: {0}; находок: {1}; правил с IP-совпадениями: {2}." -f $rules.Count, $findings.Count, $ipMatchRowsArr.Count) -ForegroundColor Cyan
    exit 0
}
catch {
    Write-Host ''
    Write-Host ("ОШИБКА: " + $_.Exception.Message) -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
    exit 1
}
