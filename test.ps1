#Requires -Version 5.1
<#
.SYNOPSIS
    Аудит правил межсетевого экрана по HTML-выгрузке (policy.html) и списку IP (ip.txt).

.DESCRIPTION
    Скрипт читает HTML-таблицу правил (ищет таблицу по id/class rules/policy, а если
    не находит — таблицу с заголовками SOURCE, DESTINATION, ACTION), список ip.txt
    (строки "#..." — комментарий к следующему блоку IP) и формирует ПОЛНЫЙ аудит:
      - Итог/вердикт: оценка риска 0–100 (эвристика), счётчики HIGH/MEDIUM, кандидаты
        на удаление, топ-10 устаревших/рискованных (в консоли);
      - Кандидаты на удаление/отключение: OLD_RULE с корзинами 2–3 / 3–5 / >5 лет,
        UNUSED_ZERO_HIT, DUPLICATE, SHADOWED, UNREACHABLE, COVERED_BY_EARLIER
        (полное покрытие более ранним правилом — простые IPv4/CIDR/диапазоны/Any и
        числовые порты), BROKEN_OBJECT_REFERENCE, NO_LOGGING;
      - Рискованные/широкие правила: RDP_ANY_TO_ANY, RDP_EXTERNAL_TO_INTERNAL,
        REMOTE_ACCESS(_EXTERNAL), PERMISSIVE_ANY, TOO_WIDE, RISKY_SERVICE (RPC, NetBIOS,
        СУБД, SNMP, SIP, mDNS, LLMNR, SSDP/UPnP и т.п.);
      - Рекомендация по каждому правилу: «безопасно ли отключать» (✅ можно /
        ⚠️ условно / ⛔ не отключать / ❓ неизвестно), зачем правило и что сломается.
        ICMP разбирается по типам: Echo Request (ping) обычно можно отключать;
        ядро ICMP (Destination Unreachable/PMTUD, Time Exceeded, Parameter Problem,
        Packet Too Big, Router/Neighbor Discovery для IPv6) — нельзя; ICMP без типа —
        проверить. Рекомендации эвристические, не приказ: перед отключением проверьте
        владельца, hit count, мониторинг, сделайте экспорт/бэкап и план откатa.
      - Полная таблица всех правил с флагами, возрастом, риском и рекомендацией;
      - Findings (детали) и IP_Matches (совпадения с ip.txt; точные IP, CIDR, диапазоны,
        группы — POSSIBLE_GROUP_MATCH).

    Форматы вывода (всегда): <OutputBase>-report.html (самодостаточный HTML с фильтрами),
    <OutputBase>-summary.md, <OutputBase>.json (summary/rules/recommendations/findings/
    ip_matches/meta), CSV: -summary.csv, -findings.csv, -ip-matches.csv, -rules.csv,
    -recommendations.csv. Дополнительно (если установлен Word/Excel и не указан
    -SkipOffice): PDF через Word COM или Excel через ImportExcel/Excel COM.

    Исправленные ошибки исходной версии (28.12.2026): приватные диапазоны 10.0.0.0/8 и
    127.0.0.0/8 считались неверно (10.x дальше 10.0.0.255 — «внешними»); Test-External/
    Internal брали сети из Source+Destination+Service вместе (теперь раздельно); даты
    dd.MM.yyyy парсились как MM.dd (теперь день.месяц.год).

    Внешние модули:
      - ImportExcel / Word COM — НЕ обязательны: без них работают HTML/MD/JSON/CSV.
      - Скрипт не использует Internet Explorer COM, сеть не нужен, систему не меняет.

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

.PARAMETER SkipOffice
    Не пытаться строить PDF (Word COM) и Excel — быстрее; HTML/MD/JSON/CSV пишутся всегда.
    Удобно для запуска на машинах без Office и для тестов на фикстурах.

.PARAMETER TopN
    Сколько строк показывать в топах консоли и Markdown (по умолчанию 10).

.EXAMPLE
    .\policy_audit.ps1 -HtmlPath .\policy.html -IpFilePath .\ip.txt
    .\policy_audit.ps1 -HtmlPath .\policy.html -IpFilePath .\ip.txt -SkipOffice -TopN 15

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
    [int]$RegexTimeoutSeconds = 60,
    [switch]$SkipOffice,
    [int]$TopN = 10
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
$script:RuleAudit = New-Object 'System.Collections.Generic.List[object]'
# Кэши для ускорения на сотнях правил (значения детерминированные в рамках запуска)
$script:AnyCache = @{}
$script:ExtCache = @{}
$script:IntCache = @{}
$script:CandCache = @{}
$script:NameTokCache = @{}
$script:CandMatchCache = @{}
$script:ExactObjCache = @{}
$script:NetObjCache = @{}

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
$script:RxTableTag    = New-Rx '(?is)<table\b([^>]*)>|</table\s*>'
$script:RxTr          = New-Rx '(?is)<tr\b[^>]*>(.*?)</tr>'
$script:RxTd          = New-Rx '(?is)<t[dh]\b[^>]*>(.*?)</t[dh]>'
$script:RxCell        = New-Rx '(?is)<t[dh]\b([^>]*)>(.*?)</t[dh]>'
$script:RxColspan     = New-Rx '(?i)\bcolspan\s*=\s*["'']?\s*(\d+)'
$script:RxRowspan     = New-Rx '(?i)\browspan\s*=\s*["'']?\s*(\d+)'
$script:RxDisabledD   = New-Rx '(?i)^\s*d\s*\d+\b'
$script:RxRuleNoLike  = New-Rx '(?i)^\s*(?:d\s*\d+|\d+(?:\.\d+)?)\s*(?:\(\s*disabled\s*\))?\s*$'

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
    'remote desktop','remote','desktop','ms-wbt-server','terminal services','terminal','services','microsoft',
    'echo','request','reply','echo-request','echo request','echo-reply','echo reply','destination','unreachable',
    'time','exceeded','parameter','problem','packet','too','big','router','advertisement','solicitation',
    'neighbor','discovery','fragment','fragmentation','needed','redirect','timestamp','address','mask','type','code',
    'icmp echo request','echo request','destination unreachable','time exceeded','parameter problem','packet too big',
    'router advertisement','router solicitation','neighbor discovery','neighbor solicitation','neighbor advertisement',
    'fragmentation needed','source quench','address mask'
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
    $cacheKey = [string]$Value
    if ($script:AnyCache.ContainsKey($cacheKey)) { return [bool]$script:AnyCache[$cacheKey] }
    $s = ($Value -replace '\s+', ' ').Trim().ToLowerInvariant()
    $res = $false
    if ($s -in @('any','all','*','any-ipv4','any-ipv6','any ipv4','any ipv6','any-ip','any ip','any4','any6','0.0.0.0/0','::/0','любой','любая','любые','все','всё')) {
        $res = $true
    } elseif ($s -match '(^|[\s,;(/|])any(-ipv4|-ipv6| ipv4| ipv6|4|6)?([\s,;)/|]|$)') { $res = $true }
    elseif ($s -match '(^|[\s,;(/|])\*([\s,;)/|]|$)' -or $s -match '0\.0\.0\.0/0' -or $s -match '::/0') { $res = $true }
    $script:AnyCache[$cacheKey] = $res
    return $res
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
    if ($Ip -ge [uint64]167772160  -and $Ip -le [uint64]184549375)  { return $true } # 10.0.0.0/8 (10.0.0.0–10.255.255.255)
    if ($Ip -ge [uint64]2886729728 -and $Ip -le [uint64]2887778303) { return $true } # 172.16.0.0/12
    if ($Ip -ge [uint64]3232235520 -and $Ip -le [uint64]3232301055) { return $true } # 192.168.0.0/16
    if ($Ip -ge [uint64]2130706432 -and $Ip -le [uint64]2147483647) { return $true } # 127.0.0.0/8 (127.0.0.0–127.255.255.255)
    if ($Ip -ge [uint64]2851995648 -and $Ip -le [uint64]2852061183) { return $true } # 169.254.0.0/16
    if ($Ip -ge [uint64]1681915904 -and $Ip -le [uint64]1686110207) { return $true } # 100.64.0.0/10 (CGNAT)
    return $false
}

function Get-ExactIpObjects {
    param([string]$Text)
    $ck = [string]$Text
    if ($script:ExactObjCache.ContainsKey($ck)) { return $script:ExactObjCache[$ck] }
    $list = New-Object 'System.Collections.Generic.List[object]'
    if (-not [string]::IsNullOrEmpty($Text)) {
        foreach ($m in $script:RxIpv4.Matches($Text)) {
            $ip = $m.Groups[1].Value
            $u = Convert-Ipv4ToUInt64 $ip
            if ($null -eq $u) { continue }
            $list.Add([PSCustomObject]@{ Kind='exact'; Display=$ip; Start=[uint64]$u; End=[uint64]$u; Prefix=32 })
        }
    }
    $arr = $list.ToArray()
    $script:ExactObjCache[$ck] = $arr
    return $arr
}

function Get-NetworkObjects {
    param([string]$Text)
    $ck = [string]$Text
    if ($script:NetObjCache.ContainsKey($ck)) { return $script:NetObjCache[$ck] }
    $list = New-Object 'System.Collections.Generic.List[object]'
    if (-not [string]::IsNullOrEmpty($Text)) {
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
    }
    $arr = $list.ToArray()
    $script:NetObjCache[$ck] = $arr
    return $arr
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
    $ck = [string]$Text
    if ($script:NameTokCache.ContainsKey($ck)) { return ,$script:NameTokCache[$ck] }
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if (-not [string]::IsNullOrWhiteSpace($Text)) {
        $lower = $Text.ToLowerInvariant()
        foreach ($m in [regex]::Matches($lower, '[\p{L}\p{N}][\p{L}\p{N}_\-\.]{1,}')) {
            $t = $m.Value
            if ($t.Length -ge 3 -and -not $script:StopWords.Contains($t)) { [void]$set.Add($t) }
        }
    }
    $script:NameTokCache[$ck] = $set
    return ,$set
}

<#
    Разбивает ячейку SOURCE/DESTINATION/SERVICE на кандидатов-имён объектов/групп.
    IP, CIDR, диапазоны IP, порты, протоколы и Any отбрасываются.
#>
function Get-CellNameCandidates {
    param([string]$Cell)
    $ck = [string]$Cell
    if ($script:CandCache.ContainsKey($ck)) { return $script:CandCache[$ck] }
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Cell)) { $script:CandCache[$ck] = @(); return @() }
    if (Test-AnyValue $Cell) { $script:CandCache[$ck] = @(); return @() }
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
    $arr = $result.ToArray()
    $script:CandCache[$ck] = $arr
    return $arr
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

function Convert-TableToGridRows {
    param([string]$TableHtml)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $pending = @{}
    foreach ($tr in $script:RxTr.Matches($TableHtml)) {
        $body = $tr.Groups[1].Value
        $raw = New-Object 'System.Collections.Generic.List[object]'
        foreach ($cm in $script:RxCell.Matches($body)) {
            $attrs = $cm.Groups[1].Value
            $txt = Convert-CellText $cm.Groups[2].Value
            $cs = 1; $rs = 1
            $mcs = $script:RxColspan.Match($attrs)
            if ($mcs.Success) { $v = 0; if ([int]::TryParse($mcs.Groups[1].Value, [ref]$v)) { $cs = [Math]::Min(64, [Math]::Max(1, $v)) } }
            $mrs = $script:RxRowspan.Match($attrs)
            if ($mrs.Success) { $v = 0; if ([int]::TryParse($mrs.Groups[1].Value, [ref]$v)) { $rs = [Math]::Min(200, [Math]::Max(1, $v)) } }
            $raw.Add([PSCustomObject]@{ Text = $txt; ColSpan = $cs; RowSpan = $rs })
        }
        if ($raw.Count -eq 0 -and $pending.Count -eq 0) { continue }
        $preKeys = @($pending.Keys)
        $cellList = New-Object 'System.Collections.Generic.List[string]'
        $ci = 0; $col = 0; $guard = 0
        while ($col -lt 300 -and $guard -lt 2000) {
            $guard++
            $hasPending = ($pending.ContainsKey($col) -and [int]$pending[$col].Remain -gt 0)
            if ($hasPending) {
                while ($cellList.Count -le $col) { $cellList.Add('') }
                $cellList[$col] = [string]$pending[$col].Text
                $col++
                continue
            }
            if ($ci -ge $raw.Count) {
                $anyLater = $false
                foreach ($k in @($pending.Keys)) {
                    if ([int]$pending[$k].Remain -gt 0 -and [int]$k -ge $col) { $anyLater = $true; break }
                }
                if (-not $anyLater) { break }
                $col++
                continue
            }
            $cell = $raw[$ci]; $ci++
            while ($cellList.Count -lt ($col + $cell.ColSpan)) { $cellList.Add('') }
            for ($k = 0; $k -lt $cell.ColSpan; $k++) {
                $cellList[$col + $k] = [string]$cell.Text
                if ($cell.RowSpan -gt 1) { $pending[$col + $k] = @{ Remain = [int]$cell.RowSpan - 1; Text = [string]$cell.Text } }
            }
            $col += $cell.ColSpan
        }
        foreach ($k in $preKeys) {
            if ($pending.ContainsKey($k)) {
                $pending[$k].Remain = [int]$pending[$k].Remain - 1
                if ([int]$pending[$k].Remain -le 0) { $pending.Remove($k) }
            }
        }
        $hasText = $false
        foreach ($c in $cellList) { if ($c -and $c.Trim()) { $hasText = $true; break } }
        if ($hasText) { $rows.Add([PSCustomObject]@{ Cells = $cellList.ToArray() }) }
    }
    return $rows.ToArray()
}

function Get-TableRows {
    param([string]$TableHtml)
    return Convert-TableToGridRows -TableHtml $TableHtml
}

<#
    Достаёт все таблицы с учётом вложенности (стек <table>/</table>).
    Для каждой таблицы возвращает тело без вложенных таблиц (только прямые строки).
#>
function Get-TableList {
    param([string]$CleanHtml)
    $nodes = New-Object 'System.Collections.Generic.List[object]'
    $stack = New-Object 'System.Collections.Generic.List[int]'
    foreach ($m in $script:RxTableTag.Matches($CleanHtml)) {
        $s = $m.Value
        if ($s.StartsWith('</')) {
            if ($stack.Count -gt 0) {
                $idx = $stack[$stack.Count - 1]
                $stack.RemoveAt($stack.Count - 1)
                $nodes[$idx].BodyEnd = $m.Index
                $nodes[$idx].CloseEnd = $m.Index + $m.Length
            }
        } else {
            $attrs = ''
            if ($s.Length -gt 6) { $attrs = $s.Substring(6, $s.Length - 7).Trim() }
            $parent = -1
            if ($stack.Count -gt 0) { $parent = $stack[$stack.Count - 1] }
            $node = [PSCustomObject]@{ TagStart = $m.Index; OpenEnd = $m.Index + $m.Length; BodyEnd = $CleanHtml.Length; CloseEnd = $CleanHtml.Length; Attrs = $attrs; Parent = $parent }
            $nodes.Add($node)
            $stack.Add($nodes.Count - 1)
        }
    }
    while ($stack.Count -gt 0) {
        $idx = $stack[$stack.Count - 1]
        $stack.RemoveAt($stack.Count - 1)
        $nodes[$idx].BodyEnd = $CleanHtml.Length
        $nodes[$idx].CloseEnd = $CleanHtml.Length
    }
    $out = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $nodes.Count; $i++) {
        $n = $nodes[$i]
        $children = New-Object 'System.Collections.Generic.List[object]'
        for ($j = 0; $j -lt $nodes.Count; $j++) {
            if ($j -ne $i -and $nodes[$j].Parent -eq $i) {
                $children.Add([PSCustomObject]@{ S = [int]$nodes[$j].TagStart; E = [int]$nodes[$j].CloseEnd })
            }
        }
        $sorted = @($children | Sort-Object S)
        $sb = New-Object System.Text.StringBuilder
        $pos = [int]$n.OpenEnd
        foreach ($ch in $sorted) {
            $cs = [int]$ch.S; $ce = [int]$ch.E
            if ($cs -lt $pos -or $cs -gt $n.BodyEnd) { continue }
            if ($cs -gt $pos) { [void]$sb.Append($CleanHtml.Substring($pos, $cs - $pos)) }
            $pos = [Math]::Min($ce, [int]$n.BodyEnd)
        }
        if ($pos -lt $n.BodyEnd) { [void]$sb.Append($CleanHtml.Substring($pos, [int]$n.BodyEnd - $pos)) }
        $out.Add([PSCustomObject]@{ TableNo = $i + 1; Attrs = $n.Attrs; DirectHtml = $sb.ToString(); Rows = @(Convert-TableToGridRows -TableHtml $sb.ToString()) })
    }
    return $out.ToArray()
}

function Merge-HeaderRows {
    param([string[]]$A, [string[]]$B)
    $len = [Math]::Max(@($A).Count, @($B).Count)
    $out = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $len; $i++) {
        $parts = New-Object 'System.Collections.Generic.List[string]'
        foreach ($src in @($A, $B)) {
            if ($null -eq $src -or $i -ge @($src).Count) { continue }
            $t = ([string]$src[$i] -replace '\s+', ' ').Trim()
            if (-not $t) { continue }
            if ($parts.Count -eq 0 -or $parts[$parts.Count - 1] -ne $t) { $parts.Add($t) }
        }
        $out.Add(($parts -join ' '))
    }
    return $out.ToArray()
}

function Test-LooksLikeRuleNumber {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return $script:RxRuleNoLike.IsMatch($Value)
}

function Test-DisabledRuleNumber {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    if ($Value.ToLowerInvariant().Contains('disabled')) { return $true }
    return $script:RxDisabledD.IsMatch($Value)
}

function Test-TranslatedValuePresent {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $t = (($Value -replace '\s+', ' ').Trim().ToLowerInvariant())
    return -not ($t -in @('original','оригинал','оригинальный','-','—','–','none','нет','n/a','na','same','как есть'))
}

<#
    Сопоставляет заголовки столбцов с ролями. Возвращает хэш-таблицу:
    RuleNumber, RuleName, Source, Destination, Service, Action, Track, InstallOn, Comment,
    Time, HitCount, TranslatedSource, TranslatedDestination, TranslatedService (индексы).
#>
function Get-ColumnMap {
    param([string[]]$Cells)
    $map = @{}
    if ($null -eq $Cells) { return $map }
    for ($i = 0; $i -lt $Cells.Count; $i++) {
        $h = ($Cells[$i] -replace '\s+', ' ').Trim().ToLowerInvariant()
        if (-not $h) { continue }
        $n = ($h -replace '[\s_\-/\\#№\.]+', '')
        if ($n -match 'translated' -or $h.StartsWith('translated') -or $h -match '\snat\s' -or $n.StartsWith('nat')) {
            if ($n -match 'source|src') { if (-not $map.ContainsKey('TranslatedSource')) { $map['TranslatedSource'] = $i }; continue }
            if ($n -match 'destination|dest|dst') { if (-not $map.ContainsKey('TranslatedDestination')) { $map['TranslatedDestination'] = $i }; continue }
            if ($n -match 'service') { if (-not $map.ContainsKey('TranslatedService')) { $map['TranslatedService'] = $i }; continue }
            continue
        }
        if (-not $map.ContainsKey('RuleNumber')) {
            if ($n -in @('no','num','number','id','rulenum','rulenumber','ruleid','ruleno','номер','номерправила','правило') -or $h -match '^rule\s*(#|no\.?|num|number|id)\b' -or $n -eq 'rule') {
                $map['RuleNumber'] = $i; continue
            }
        }
        if (-not $map.ContainsKey('RuleName')) {
            if ($n -match 'name' -or $n -in @('rule','имя','название','правило')) { $map['RuleName'] = $i; continue }
        }
        if (-not $map.ContainsKey('Source')) {
            if ($n -match 'source|src|источник' -or $n.StartsWith('from')) { $map['Source'] = $i; continue }
        }
        if (-not $map.ContainsKey('Destination')) {
            if ($n -match 'destination|dest|dst|назнач' -or $n.EndsWith('to')) { $map['Destination'] = $i; continue }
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
        if (-not $map.ContainsKey('InstallOn')) {
            if ($n -match 'installon' -or $n -eq 'install' -or $n -match 'установ') { $map['InstallOn'] = $i; continue }
        }
        if (-not $map.ContainsKey('Comment')) {
            if ($n -match 'comment|коммент|примеч') { $map['Comment'] = $i; continue }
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
    # Европейский формат dd.MM.yyyy (день.месяц.год) — явно, чтобы InvariantCulture не переставил день и месяц
    if ($t -match '^(\d{1,2})\.(\d{1,2})\.(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$') {
        try {
            $hh = 0; $mi = 0; $ss = 0
            if ($Matches[4]) { [void][int]::TryParse($Matches[4], [ref]$hh) }
            if ($Matches[5]) { [void][int]::TryParse($Matches[5], [ref]$mi) }
            if ($Matches[6]) { [void][int]::TryParse($Matches[6], [ref]$ss) }
            return [datetime]::new([int]$Matches[3], [int]$Matches[2], [int]$Matches[1], $hh, $mi, $ss)
        } catch { return $null }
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
    if ($s -match '[,\s;]\s*\d{1,5}(\s*[,;\s]|$)') {
        # ниже посчитаем уникальные порты; здесь только грубая проверка диапазона
    }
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
    $ck = [string]$Value
    if ($script:ExtCache.ContainsKey($ck)) { return [bool]$script:ExtCache[$ck] }
    $res = $false
    if (Test-AnyValue $Value) { $res = $true }
    else {
        $s = ($Value -replace '\s+', ' ').Trim().ToLowerInvariant()
        if ($s -match '(^|[\s,;])(external|internet|untrust|outside|public|wan|внешн[а-я]*|интернет)($|[\s,;])') { $res = $true }
        else {
            foreach ($ip in $ExactIps) {
                if (Test-PrivateUInt64 $ip.Start) { continue }
                if (Test-IpInEntries -Ip $ip.Start -Entries $IpEntries) { continue }
                $res = $true; break
            }
            if (-not $res) {
                foreach ($net in $Networks) {
                    if ((Test-PrivateUInt64 $net.Start) -and (Test-PrivateUInt64 $net.End)) { continue }
                    if (Test-NetworkCoveredByEntries -Net $net -Entries $IpEntries) { continue }
                    $res = $true; break
                }
            }
        }
    }
    $script:ExtCache[$ck] = $res
    return $res
}

function Test-CandidateMatchesBlock {
    param([string]$Candidate, [object]$Block)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    $cand = $Candidate.Trim()
    if ($null -eq $Block) { return $false }
    $mkey = $cand.ToLowerInvariant() + '||' + [string]$Block.Comment + '||' + [string]$Block.Group
    if ($script:CandMatchCache.ContainsKey($mkey)) { return [bool]$script:CandMatchCache[$mkey] }
    $res = $false
    if ($Block.Group -and $cand.Equals($Block.Group, [System.StringComparison]::OrdinalIgnoreCase)) { $res = $true }
    elseif ($null -ne $Block.Tokens -and $null -ne $Block.Tokens.Contains) {
        $tokens = Get-NameTokens $cand
        if ($null -ne $tokens) {
            if ($Block.Group) {
                if ($tokens.Contains($Block.Group.ToLowerInvariant())) { $res = $true }
                else {
                    foreach ($gt in (Get-NameTokens $Block.Group)) {
                        if ($tokens.Contains($gt)) { $res = $true; break }
                    }
                }
            }
            if (-not $res) {
                foreach ($t in $tokens) {
                    if ($Block.Tokens.Contains($t)) { $res = $true; break }
                }
            }
        }
    }
    $script:CandMatchCache[$mkey] = $res
    return $res
}

function Test-InternalDestination {
    param([string]$Value, [object[]]$ExactIps, [object[]]$Networks, [object[]]$IpEntries, [object[]]$IpBlocks)
    $ck = [string]$Value
    if ($script:IntCache.ContainsKey($ck)) { return [bool]$script:IntCache[$ck] }
    $res = $false
    if (Test-AnyValue $Value) { $res = $false }
    else {
        $s = ($Value -replace '\s+', ' ').Trim().ToLowerInvariant()
        if ($s -match '(^|[\s,;])(lan|internal|inside|local|trust|trusted|private|corp|intranet|dmz|внутр[а-я]*|локал[а-я]*|довер[а-я]*)($|[\s,;])') { $res = $true }
        else {
            $anyAddress = $false; $bad = $false
            foreach ($ip in $ExactIps) {
                $anyAddress = $true
                if (-not (Test-PrivateUInt64 $ip.Start) -and -not (Test-IpInEntries -Ip $ip.Start -Entries $IpEntries)) { $bad = $true; break }
            }
            if (-not $bad) {
                foreach ($net in $Networks) {
                    $anyAddress = $true
                    if (-not ((Test-PrivateUInt64 $net.Start) -and (Test-PrivateUInt64 $net.End))) {
                        if (-not (Test-NetworkCoveredByEntries -Net $net -Entries $IpEntries)) { $bad = $true; break }
                    }
                }
            }
            if ($bad) { $res = $false }
            elseif ($anyAddress) { $res = $true }
            else {
                foreach ($cand in (Get-CellNameCandidates $Value)) {
                    foreach ($b in $IpBlocks) {
                        if (Test-CandidateMatchesBlock -Candidate $cand -Block $b) { $res = $true; break }
                    }
                    if ($res) { break }
                }
            }
        }
    }
    $script:IntCache[$ck] = $res
    return $res
}

# ---------------------------------------------------------------------------
# Сопоставление правил с ip.txt и поиск возможных групп
# ---------------------------------------------------------------------------

function Set-RuleIpMatches {
    param([object]$Rule, [object[]]$IpEntries)
    $matched = [ordered]@{}
    $types = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rip in $Rule.ExactIps) {
        $candEntries = New-Object 'System.Collections.Generic.List[object]'
        $disp = [string]$rip.Display
        if ($null -ne $script:IpExactMap -and $script:IpExactMap.ContainsKey($disp)) {
            foreach ($ee in $script:IpExactMap[$disp]) { $candEntries.Add($ee) }
        }
        if ($null -ne $script:IpOtherEntries) {
            foreach ($oe in $script:IpOtherEntries) { if ($rip.Start -ge $oe.Start -and $rip.Start -le $oe.End) { $candEntries.Add($oe) } }
        }
        foreach ($e in $candEntries) {
            $comment = $e.Comment
            if ([string]::IsNullOrWhiteSpace($comment)) { $comment = '(без комментария)' }
            $key = $rip.Display + '|' + $comment
            if (-not $matched.Contains($key)) { $matched[$key] = [PSCustomObject]@{ IP=$rip.Display; Comment=$comment } }
            if ($e.Kind -eq 'exact') { [void]$types.Add('exact') } else { [void]$types.Add('in ' + $e.Display) }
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
            # если имя состоит из нескольких слов — проверить и отдельные слова
            if ($seen.Add($cand)) { $unknown.Add($cand) }
        }
    }
    return $unknown.ToArray()
}

# ---------------------------------------------------------------------------
# Check Point v2: сервисы (резолв по объектам), объекты/пользователи/сервисы, NAT
# ---------------------------------------------------------------------------

<#
    Поиск имени объекта/сервиса в тексте как отдельного токена
    (границы: не буква/цифра, не '_' и не '-'). Аналог contains_name_token в Rust.
#>
function Test-NameTokenInText {
    param([string]$Haystack, [string]$Name)
    if ([string]::IsNullOrWhiteSpace($Haystack) -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    $h = $Haystack.ToLowerInvariant()
    $n = $Name.Trim().ToLowerInvariant()
    if ($n.Length -eq 0 -or $h.Length -lt $n.Length) { return $false }
    $start = 0
    while ($start -le ($h.Length - $n.Length)) {
        $pos = $h.IndexOf($n, $start, [System.StringComparison]::Ordinal)
        if ($pos -lt 0) { break }
        $beforeOk = $true
        if ($pos -gt 0) {
            $c = $h[$pos - 1]
            if ([char]::IsLetterOrDigit($c) -or $c -eq '_' -or $c -eq '-') { $beforeOk = $false }
        }
        $afterOk = $true
        $end = $pos + $n.Length
        if ($end -lt $h.Length) {
            $c = $h[$end]
            if ([char]::IsLetterOrDigit($c) -or $c -eq '_' -or $c -eq '-') { $afterOk = $false }
        }
        if ($beforeOk -and $afterOk) { return $true }
        $start = $pos + 1
    }
    return $false
}

function Add-ServiceResolution {
    param([string]$Cell, [object[]]$Services, [int]$Depth, [System.Text.StringBuilder]$Sb)
    if ($Depth -gt 5) { return }
    foreach ($s in @($Services)) {
        if ([string]::IsNullOrWhiteSpace([string]$s.Name)) { continue }
        if (-not (Test-NameTokenInText -Haystack $Cell -Name ([string]$s.Name))) { continue }
        if (-not [string]::IsNullOrWhiteSpace([string]$s.PortProtocol)) { [void]$Sb.Append(' ' + (([string]$s.PortProtocol) -replace '/', ' ')) }
        if (-not [string]::IsNullOrWhiteSpace([string]$s.ProtocolType)) { [void]$Sb.Append(' ' + [string]$s.ProtocolType) }
        if (@($s.Members).Count -gt 0) {
            Add-ServiceResolution -Cell ((@($s.Members)) -join ', ') -Services $Services -Depth ($Depth + 1) -Sb $Sb
        }
    }
}

function Resolve-ServiceText {
    param([string]$Service, [object[]]$Services)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append([string]$Service)
    if (@($Services).Count -gt 0) { Add-ServiceResolution -Cell ([string]$Service) -Services $Services -Depth 0 -Sb $sb }
    return $sb.ToString()
}

function Split-ListValue {
    param([string]$Value)
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Value)) { return @() }
    foreach ($p in ($Value -split '[,;]')) {
        $t = ($p -replace '\s+', ' ').Trim()
        if ($t) { $out.Add($t) }
    }
    return $out.ToArray()
}

<#
    Разбор таблиц Check Point помимо правил: Address Translation Policy, Network Objects, Users, Services.
    Возвращает KnownNames/KnownTokens (как v1: все значения не-правил-таблиц), объекты, пользователей,
    сервисы, NAT-policy, число таблиц объектов (objects+users+services).
#>
function Get-CpAuxTables {
    param([object[]]$Tables, [int]$RulesTableNo)
    $knownNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $knownTokens = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $objects = New-Object 'System.Collections.Generic.List[object]'
    $users = New-Object 'System.Collections.Generic.List[object]'
    $services = New-Object 'System.Collections.Generic.List[object]'
    $natPolicy = New-Object 'System.Collections.Generic.List[object]'
    $objectTablesFound = 0
    $rxTok = New-Object System.Text.RegularExpressions.Regex('[\p{L}\p{N}][\p{L}\p{N}_\-\.]{1,}', [System.Text.RegularExpressions.RegexOptions]::Compiled)

    foreach ($t in @($Tables)) {
        if ([int]$t.TableNo -eq $RulesTableNo) { continue }
        $rows = @($t.Rows)
        if ($rows.Count -eq 0) { continue }
        foreach ($row in $rows) {
            foreach ($val in @($row.Cells)) {
                $v = [string]$val
                if ([string]::IsNullOrWhiteSpace($v)) { continue }
                $vt = $v.Trim()
                if ($vt.Length -ge 2 -and $vt.Length -le 200) { [void]$knownNames.Add($vt) }
                foreach ($m in $rxTok.Matches($vt.ToLowerInvariant())) { [void]$knownTokens.Add($m.Value) }
            }
        }
        $headers0 = New-Object 'System.Collections.Generic.List[string]'
        foreach ($c in @($rows[0].Cells)) { $headers0.Add((($c -replace '\s+', ' ').Trim().ToLowerInvariant())) }
        $combined = $headers0
        if ($rows.Count -ge 2) {
            $merged = Merge-HeaderRows -A $rows[0].Cells -B $rows[1].Cells
            $combined = New-Object 'System.Collections.Generic.List[string]'
            foreach ($c in $merged) { $combined.Add((($c -replace '\s+', ' ').Trim().ToLowerInvariant())) }
        }
        $hasTranslated = (@($combined | Where-Object { $_ -match 'translated' }).Count -gt 0)
        $hasOriginal = (@($combined | Where-Object { $_ -match 'original' }).Count -gt 0)
        $hasMethod = (@($headers0 | Where-Object { $_ -eq 'method' -or $_ -match 'method' }).Count -gt 0)
        if ($hasTranslated -and ($hasOriginal -or $hasMethod)) {
            $secondIsHeader = $false
            if ($rows.Count -ge 2) {
                $hasPacket = (@($headers0 | Where-Object { $_ -match 'packet' }).Count -gt 0)
                $nextLooksHdr = $false
                $nextLooksNum = $false
                foreach ($c in @($rows[1].Cells)) {
                    $l = ([string]$c).ToLowerInvariant()
                    if ($l -match 'source|destination|service') { $nextLooksHdr = $true }
                    if (Test-LooksLikeRuleNumber ([string]$c)) { $nextLooksNum = $true }
                }
                $secondIsHeader = ($hasPacket -and $nextLooksHdr -and (-not $nextLooksNum))
            }
            $hr = if ($secondIsHeader) { 2 } else { 1 }
            $hdrCells = if ($hr -ge 2) { @($combined) } else { @($headers0) }
            $nmap = @{}
            for ($hi = 0; $hi -lt $hdrCells.Count; $hi++) {
                $h = [string]$hdrCells[$hi]
                $hn = ($h -replace '[\s_\-/\\#№\.]+', '')
                if (-not $nmap.ContainsKey('RuleNumber') -and $hn -in @('no','num','number','id','№')) { $nmap['RuleNumber'] = $hi }
                elseif (-not $nmap.ContainsKey('OriginalSource') -and $h -match 'original' -and $h -match 'source|src') { $nmap['OriginalSource'] = $hi }
                elseif (-not $nmap.ContainsKey('OriginalDestination') -and $h -match 'original' -and $h -match 'destination|dest') { $nmap['OriginalDestination'] = $hi }
                elseif (-not $nmap.ContainsKey('OriginalService') -and $h -match 'original' -and $h -match 'service') { $nmap['OriginalService'] = $hi }
                elseif (-not $nmap.ContainsKey('TranslatedSource') -and $h -match 'translated' -and $h -match 'source|src') { $nmap['TranslatedSource'] = $hi }
                elseif (-not $nmap.ContainsKey('TranslatedDestination') -and $h -match 'translated' -and $h -match 'destination|dest') { $nmap['TranslatedDestination'] = $hi }
                elseif (-not $nmap.ContainsKey('TranslatedService') -and $h -match 'translated' -and $h -match 'service') { $nmap['TranslatedService'] = $hi }
                elseif (-not $nmap.ContainsKey('Method') -and ($h -eq 'method' -or $h -match 'method')) { $nmap['Method'] = $hi }
                elseif (-not $nmap.ContainsKey('InstallOn') -and $hn -match 'installon') { $nmap['InstallOn'] = $hi }
                elseif (-not $nmap.ContainsKey('Comment') -and $h -match 'comment|коммент') { $nmap['Comment'] = $hi }
            }
            if (-not $nmap.ContainsKey('RuleNumber')) { $nmap['RuleNumber'] = 0 }
            for ($ri = $hr; $ri -lt $rows.Count; $ri++) {
                $cells = @($rows[$ri].Cells)
                $num = Get-CellByMap $cells $nmap 'RuleNumber'
                $os = Get-CellByMap $cells $nmap 'OriginalSource'
                $od = Get-CellByMap $cells $nmap 'OriginalDestination'
                $ov = Get-CellByMap $cells $nmap 'OriginalService'
                if ([string]::IsNullOrWhiteSpace($num) -and [string]::IsNullOrWhiteSpace($os) -and [string]::IsNullOrWhiteSpace($od) -and [string]::IsNullOrWhiteSpace($ov)) { continue }
                $natPolicy.Add([PSCustomObject]@{
                    RuleNumber=$num; OriginalSource=$os; OriginalDestination=$od; OriginalService=$ov
                    TranslatedSource=(Get-CellByMap $cells $nmap 'TranslatedSource')
                    TranslatedDestination=(Get-CellByMap $cells $nmap 'TranslatedDestination')
                    TranslatedService=(Get-CellByMap $cells $nmap 'TranslatedService')
                    Method=(Get-CellByMap $cells $nmap 'Method'); InstallOn=(Get-CellByMap $cells $nmap 'InstallOn'); Comment=(Get-CellByMap $cells $nmap 'Comment')
                })
            }
            continue
        }
        # Таблица с колонкой Name в первых 3 строках — объекты/пользователи/сервисы
        $hdrRow = -1; $nameIdx = -1
        $maxScan = [Math]::Min(3, $rows.Count)
        for ($ri = 0; $ri -lt $maxScan -and $hdrRow -lt 0; $ri++) {
            $hs = New-Object 'System.Collections.Generic.List[string]'
            foreach ($c in @($rows[$ri].Cells)) { $hs.Add((($c -replace '\s+', ' ').Trim().ToLowerInvariant())) }
            for ($hi = 0; $hi -lt $hs.Count; $hi++) {
                $hn = ($hs[$hi] -replace '[\s_\-/\\#№\.]+', '')
                if ($hn -in @('name','objectname','имя','название')) { $hdrRow = $ri; $nameIdx = $hi; break }
            }
        }
        if ($hdrRow -lt 0) { continue }
        $hs = New-Object 'System.Collections.Generic.List[string]'
        foreach ($c in @($rows[$hdrRow].Cells)) { $hs.Add((($c -replace '\s+', ' ').Trim().ToLowerInvariant())) }
        $isServices = $false; $isUsers = $false; $isObjects = $false
        foreach ($h in $hs) {
            if ($h -match 'match for any|port/protocol|protocol type' -or ($h -match 'port' -and $h -match 'protocol')) { $isServices = $true }
        }
        if (-not $isServices) {
            foreach ($h in $hs) {
                if ($h -match 'expiration|member of groups|authentication method|allow from|allow to') { $isUsers = $true }
            }
        }
        if (-not $isServices -and -not $isUsers) {
            foreach ($h in $hs) {
                if ($h -match 'type' -or $h -eq 'ip' -or $h -match 'netmask' -or $h -match 'members' -or $h -eq 'value' -or $h -match 'nat address') { $isObjects = $true }
            }
        }
        if (-not ($isServices -or $isUsers -or $isObjects)) { continue }
        $objectTablesFound++
        $findCol = {
            param([object[]]$Headers, [string]$Pattern, [string]$Exact = '')
            for ($ci = 0; $ci -lt $Headers.Count; $ci++) {
                $h = [string]$Headers[$ci]
                if ($Exact -and $h -eq $Exact) { return $ci }
                if ($Pattern -and $h -match $Pattern) { return $ci }
            }
            return -1
        }
        if ($isServices) {
            $cType = & $findCol $hs 'type'; $cPort = & $findCol $hs 'port/protocol|port.*protocol'; $cPType = & $findCol $hs 'protocol type'
            $cMfa = & $findCol $hs 'match for any'; $cSPort = & $findCol $hs 'source port'; $cMembers = & $findCol $hs 'members'; $cComment = & $findCol $hs 'comment'
            for ($ri = $hdrRow + 1; $ri -lt $rows.Count; $ri++) {
                $cells = @($rows[$ri].Cells)
                if ($nameIdx -ge $cells.Count) { continue }
                $nm = ([string]$cells[$nameIdx]).Trim()
                if (-not $nm) { continue }
                $mfaRaw = ''; if ($cMfa -ge 0 -and $cMfa -lt $cells.Count) { $mfaRaw = ([string]$cells[$cMfa]).Trim().ToLowerInvariant() }
                $mfa = ($mfaRaw -in @('yes','y','true','да','1','match for any'))
                $vType=''; if ($cType -ge 0 -and $cType -lt $cells.Count) { $vType = [string]$cells[$cType] }
                $vPort=''; if ($cPort -ge 0 -and $cPort -lt $cells.Count) { $vPort = [string]$cells[$cPort] }
                $vPType=''; if ($cPType -ge 0 -and $cPType -lt $cells.Count) { $vPType = [string]$cells[$cPType] }
                $vSPort=''; if ($cSPort -ge 0 -and $cSPort -lt $cells.Count) { $vSPort = [string]$cells[$cSPort] }
                $vMembers=@(); if ($cMembers -ge 0 -and $cMembers -lt $cells.Count) { $vMembers = @(Split-ListValue ([string]$cells[$cMembers])) }
                $vComment=''; if ($cComment -ge 0 -and $cComment -lt $cells.Count) { $vComment = [string]$cells[$cComment] }
                $services.Add([PSCustomObject]@{
                    Name=$nm; Type=$vType; PortProtocol=$vPort; ProtocolType=$vPType; MatchForAny=$mfa
                    SourcePort=$vSPort; Members=$vMembers; Comments=$vComment
                })
            }
        } elseif ($isUsers) {
            $cType = & $findCol $hs 'type'; $cExp = & $findCol $hs 'expiration'; $cGroups = & $findCol $hs 'member of groups'; $cAuth = & $findCol $hs 'authentication method'
            $cFrom = & $findCol $hs 'allow from'; $cTo = & $findCol $hs 'allow to'; $cComment = & $findCol $hs 'comment'
            for ($ri = $hdrRow + 1; $ri -lt $rows.Count; $ri++) {
                $cells = @($rows[$ri].Cells)
                if ($nameIdx -ge $cells.Count) { continue }
                $nm = ([string]$cells[$nameIdx]).Trim()
                if (-not $nm) { continue }
                $vType=''; if ($cType -ge 0 -and $cType -lt $cells.Count) { $vType = [string]$cells[$cType] }
                $vExp=''; if ($cExp -ge 0 -and $cExp -lt $cells.Count) { $vExp = [string]$cells[$cExp] }
                $vGroups=@(); if ($cGroups -ge 0 -and $cGroups -lt $cells.Count) { $vGroups = @(Split-ListValue ([string]$cells[$cGroups])) }
                $vAuth=''; if ($cAuth -ge 0 -and $cAuth -lt $cells.Count) { $vAuth = [string]$cells[$cAuth] }
                $vFrom=''; if ($cFrom -ge 0 -and $cFrom -lt $cells.Count) { $vFrom = [string]$cells[$cFrom] }
                $vTo=''; if ($cTo -ge 0 -and $cTo -lt $cells.Count) { $vTo = [string]$cells[$cTo] }
                $vComment=''; if ($cComment -ge 0 -and $cComment -lt $cells.Count) { $vComment = [string]$cells[$cComment] }
                $users.Add([PSCustomObject]@{
                    Name=$nm; Type=$vType; Expiration=$vExp; Groups=$vGroups; AuthMethod=$vAuth
                    AllowFrom=$vFrom; AllowTo=$vTo; Comments=$vComment
                })
            }
        } else {
            $cType = & $findCol $hs 'type'; $cIp = & $findCol $hs '' 'ip'; $cMask = & $findCol $hs 'netmask'; $cNat = & $findCol $hs 'nat address'
            $cMembers = & $findCol $hs 'members'; $cComment = & $findCol $hs 'comment'; $cValue = & $findCol $hs '' 'value'
            for ($ri = $hdrRow + 1; $ri -lt $rows.Count; $ri++) {
                $cells = @($rows[$ri].Cells)
                if ($nameIdx -ge $cells.Count) { continue }
                $nm = ([string]$cells[$nameIdx]).Trim()
                if (-not $nm) { continue }
                $ipVal = if ($cIp -ge 0 -and $cIp -lt $cells.Count) { [string]$cells[$cIp] } else { '' }
                if (-not $ipVal -and $cValue -ge 0 -and $cValue -lt $cells.Count) { $ipVal = [string]$cells[$cValue] }
                $vType=''; if ($cType -ge 0 -and $cType -lt $cells.Count) { $vType = [string]$cells[$cType] }
                $vMask=''; if ($cMask -ge 0 -and $cMask -lt $cells.Count) { $vMask = [string]$cells[$cMask] }
                $vNat=''; if ($cNat -ge 0 -and $cNat -lt $cells.Count) { $vNat = [string]$cells[$cNat] }
                $vMembers=@(); if ($cMembers -ge 0 -and $cMembers -lt $cells.Count) { $vMembers = @(Split-ListValue ([string]$cells[$cMembers])) }
                $vComment=''; if ($cComment -ge 0 -and $cComment -lt $cells.Count) { $vComment = [string]$cells[$cComment] }
                $objects.Add([PSCustomObject]@{
                    Name=$nm; Type=$vType; IP=$ipVal; Netmask=$vMask; NatAddress=$vNat; Members=$vMembers; Comments=$vComment
                })
            }
        }
    }
    foreach ($o in $objects) { [void]$knownNames.Add([string]$o.Name); foreach ($m in @($o.Members)) { if ($m) { [void]$knownNames.Add([string]$m) } } }
    foreach ($u in $users) { [void]$knownNames.Add([string]$u.Name); foreach ($g in @($u.Groups)) { if ($g) { [void]$knownNames.Add([string]$g) } } }
    foreach ($s in $services) { [void]$knownNames.Add([string]$s.Name); foreach ($m in @($s.Members)) { if ($m) { [void]$knownNames.Add([string]$m) } } }
    return [PSCustomObject]@{
        KnownNames=$knownNames; KnownTokens=$knownTokens; Objects=$objects.ToArray(); Users=$users.ToArray(); Services=$services.ToArray()
        NatPolicy=$natPolicy.ToArray(); ObjectTablesFound=$objectTablesFound
    }
}

function Test-AnyTextsHaveName {
    param([object[]]$Texts, [string]$Name)
    foreach ($t in @($Texts)) { if (Test-NameTokenInText -Haystack ([string]$t) -Name $Name) { return $true } }
    return $false
}

function Get-ObjectsSummary {
    param([object[]]$Rules, [object[]]$DisabledRules, [object[]]$Objects, [object[]]$Users, [object[]]$Services)
    $addrTexts = New-Object 'System.Collections.Generic.List[string]'
    $svcTexts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in @($Rules)) { $addrTexts.Add(([string]$r.Source + ' ' + [string]$r.Destination)); $svcTexts.Add([string]$r.Service) }
    foreach ($r in @($DisabledRules)) { $addrTexts.Add(([string]$r.Source + ' ' + [string]$r.Destination)); $svcTexts.Add([string]$r.Service) }
    $addrArr = $addrTexts.ToArray(); $svcArr = $svcTexts.ToArray()

    $usedObjs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($o in @($Objects)) { if (Test-AnyTextsHaveName -Texts $addrArr -Name ([string]$o.Name)) { [void]$usedObjs.Add([string]$o.Name) } }
    $changed = $true
    while ($changed) {
        $changed = $false
        foreach ($o in @($Objects)) {
            if ($usedObjs.Contains([string]$o.Name)) {
                foreach ($m in @($o.Members)) {
                    foreach ($x in @($Objects)) {
                        if ($x.Name -ieq $m) { if ($usedObjs.Add([string]$m)) { $changed = $true } }
                    }
                }
            }
        }
    }
    $unusedObjects = New-Object 'System.Collections.Generic.List[string]'
    $objGroups = 0
    foreach ($o in @($Objects)) {
        $t = ([string]$o.Type).Trim().ToLowerInvariant()
        if ($t -match 'group' -or (-not $t -and @($o.Members).Count -gt 0)) { $objGroups++ }
        if (-not $usedObjs.Contains([string]$o.Name)) { $unusedObjects.Add([string]$o.Name) }
    }

    $allGroups = New-Object 'System.Collections.Generic.List[string]'
    foreach ($u in @($Users)) {
        foreach ($g in @($u.Groups)) {
            $found = $false
            foreach ($ag in $allGroups) { if ($ag -ieq $g) { $found = $true; break } }
            if (-not $found) { $allGroups.Add([string]$g) }
        }
    }
    $usedGroups = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $unusedGroups = New-Object 'System.Collections.Generic.List[string]'
    foreach ($g in $allGroups) {
        if (Test-AnyTextsHaveName -Texts $addrArr -Name $g) { [void]$usedGroups.Add($g) } else { $unusedGroups.Add($g) }
    }
    $unusedUsers = New-Object 'System.Collections.Generic.List[string]'
    foreach ($u in @($Users)) {
        $direct = Test-AnyTextsHaveName -Texts $addrArr -Name ([string]$u.Name)
        $viaGroup = $false
        foreach ($g in @($u.Groups)) { if ($usedGroups.Contains([string]$g)) { $viaGroup = $true; break } }
        if (-not ($direct -or $viaGroup)) { $unusedUsers.Add([string]$u.Name) }
    }

    $usedSvcs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in @($Services)) { if (Test-AnyTextsHaveName -Texts $svcArr -Name ([string]$s.Name)) { [void]$usedSvcs.Add([string]$s.Name) } }
    $changed = $true
    while ($changed) {
        $changed = $false
        foreach ($s in @($Services)) {
            if ($usedSvcs.Contains([string]$s.Name)) {
                foreach ($m in @($s.Members)) {
                    foreach ($x in @($Services)) {
                        if ($x.Name -ieq $m) { if ($usedSvcs.Add([string]$m)) { $changed = $true } }
                    }
                }
            }
        }
    }
    $unusedServices = New-Object 'System.Collections.Generic.List[string]'
    $mfa = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in @($Services)) {
        if (-not $usedSvcs.Contains([string]$s.Name)) { $unusedServices.Add([string]$s.Name) }
        if ($s.MatchForAny) { $mfa.Add([string]$s.Name) }
    }
    return [PSCustomObject]@{
        Objects=@($Objects).Count; ObjectGroups=$objGroups; Users=@($Users).Count; UserGroups=$allGroups.Count; Services=@($Services).Count
        ServicesMatchForAny=$mfa.ToArray(); UnusedObjects=$unusedObjects.ToArray(); UnusedUsers=$unusedUsers.ToArray()
        UnusedUserGroups=$unusedGroups.ToArray(); UnusedServices=$unusedServices.ToArray()
    }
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
    $headCols = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $Columns) {
        if ([string]$c -match '[;"\r\n]') { $headCols.Add('"' + ([string]$c).Replace('"', '""') + '"') } else { $headCols.Add([string]$c) }
    }
    [void]$sb.AppendLine(($headCols.ToArray() -join ';'))
    if ($null -ne $Rows) {
        foreach ($r in $Rows) {
            $vals = New-Object 'System.Collections.Generic.List[string]'
            foreach ($c in $Columns) {
                $v = ''
                try { $v = [string]$r.$c } catch { $v = '' }
                if ($v -match '[;"\r\n]') { $v = '"' + $v.Replace('"', '""') + '"' }
                $vals.Add($v)
            }
            [void]$sb.AppendLine(($vals.ToArray() -join ';'))
        }
    }
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), $utf8Bom)
}

# ---------------------------------------------------------------------------
# Расширенный аудит: профиль сервисов, рекомендации, ICMP, покрытие, отчёты
# ---------------------------------------------------------------------------

$script:IcmpEchoRx = '(?i)(echo[\s_-]*request|\becho\b|\bping\b|icmpv?6?[\s/_-]*request|\btype\s*(8|128)\b)'
$script:IcmpCoreRx = '(?i)(destination[\s_-]*unreachable|unreachable|time[\s_-]*exceeded|parameter[\s_-]*problem|packet[\s_-]*too[\s_-]*big|frag(mentation)?[\s_-]*needed|router[\s_-]*(advertisement|solicitation|advert|solicit)|neighbor[\s_-]*(discovery|solicitation|advertisement)|\btype\s*(2|3|4|11|12|133|134|135|136|137)\b)'
$script:IcmpLegacyRx = '(?i)(redirect|timestamp|address[\s_-]*mask|\btype\s*(5|13|14|17|18)\b)'

$script:RecLabels = @{
    safe          = '✅ можно отключать'
    conditional   = '⚠️ условно (проверить/согласовать)'
    do_not_disable = '⛔ не отключать'
    unknown       = '❓ неизвестно — проверить владельца'
}

function Test-ProfileHasPort {
    param([object]$Profile, [int]$Port)
    if ($null -eq $Profile) { return $false }
    foreach ($p in @($Profile.Ports)) { if ([int]$p -eq $Port) { return $true } }
    foreach ($r in @($Profile.Ranges)) { if ($Port -ge [int]$r.Start -and $Port -le [int]$r.End) { return $true } }
    return $false
}

function Get-ServiceProfile {
    param([string]$Service)
    $raw = [string]$Service
    $low = ($raw -replace '\s+', ' ').Trim().ToLowerInvariant()
    $isAny = Test-AnyValue $raw
    $ports = New-Object 'System.Collections.Generic.List[int]'
    $rangeList = New-Object 'System.Collections.Generic.List[object]'
    $rxRange = New-Object System.Text.RegularExpressions.Regex('\b(\d{1,5})\s*[-–—:]\s*(\d{1,5})\b')
    $work = $rxRange.Replace($low, ' ')
    foreach ($m in $rxRange.Matches($low)) {
        $a = 0; $b = 0
        if ([int]::TryParse($m.Groups[1].Value, [ref]$a) -and [int]::TryParse($m.Groups[2].Value, [ref]$b) -and $a -ge 1 -and $b -le 65535 -and $a -le $b) {
            if (($b - $a) -le 32) { for ($p = $a; $p -le $b; $p++) { $ports.Add($p) } }
            else { $rangeList.Add([PSCustomObject]@{ Start = $a; End = $b }) }
        }
    }
    foreach ($m in [regex]::Matches($work, '(?<![a-zа-яё\d.])(\d{1,5})(?![a-zа-яё\d.])')) {
        $p = 0
        if ([int]::TryParse($m.Groups[1].Value, [ref]$p) -and $p -ge 1 -and $p -le 65535) { $ports.Add($p) }
    }
    $protocols = New-Object 'System.Collections.Generic.List[string]'
    foreach ($pm in [regex]::Matches($low, '\b(icmpv6|icmp|tcp|udp|sctp|gre|esp|ah|ipv4|ipv6|ip)\b')) {
        $pv = $pm.Groups[1].Value
        if (-not ($protocols -contains $pv)) { $protocols.Add($pv) }
    }
    $namedPorts = @(
        @('rdp|remote\s+desktop|ms-wbt-server|terminal\s+services|терминал', 3389),
        @('\bssh\b', 22), @('\btelnet\b', 23), @('\bvnc\b', 5900), @('\bwinrm\b|\bwsman\b', 5985),
        @('\bsmb\b|\bcifs\b|microsoft-ds', 445), @('\bnetbios\b', 139), @('\brpc\b', 135),
        @('\bdns\b', 53), @('\bntp\b', 123), @('\bsnmp\b', 161), @('\bsip\b', 5060),
        @('\bmdns\b', 5353), @('\bllmnr\b', 5355), @('\bssdp\b|\bupnp\b', 1900),
        @('\bhttp\b', 80), @('\bhttps\b|\bssl\b|\btls\b', 443),
        @('mssql|sql\s*server', 1433), @('\bmysql\b', 3306), @('\bpostgres(ql)?\b', 5432), @('\boracle\b', 1521),
        @('\bmongodb\b', 27017), @('\bredis\b', 6379), @('\belasticsearch\b', 9200), @('\bmemcached\b', 11211)
    )
    foreach ($np in $namedPorts) {
        if ($low -match $np[0]) { if (-not $ports.Contains([int]$np[1])) { $ports.Add([int]$np[1]) } }
    }
    $hasIcmp = ($protocols -contains 'icmp') -or ($protocols -contains 'icmpv6')
    $icmpEcho = $false; $icmpCore = $false; $icmpLegacy = $false
    if ($hasIcmp) {
        $icmpEcho = [regex]::IsMatch($low, $script:IcmpEchoRx)
        $icmpCore = [regex]::IsMatch($low, $script:IcmpCoreRx)
        $icmpLegacy = [regex]::IsMatch($low, $script:IcmpLegacyRx)
    }
    return [PSCustomObject]@{
        Raw = $raw; Low = $low; IsAny = $isAny
        Ports = @($ports | Select-Object -Unique)
        Ranges = $rangeList.ToArray()
        Protocols = $protocols.ToArray()
        HasIcmp = $hasIcmp; IcmpEcho = $icmpEcho; IcmpCore = $icmpCore; IcmpLegacy = $icmpLegacy
    }
}

function Get-RiskyServiceLabels {
    param([object]$Profile)
    $labels = New-Object 'System.Collections.Generic.List[string]'
    if ($null -eq $Profile) { return @() }
    $map = @(
        @('RDP', 3389), @('SSH', 22), @('Telnet', 23), @('VNC', 5900), @('WinRM', 5985), @('WinRM', 5986),
        @('SMB', 445), @('NetBIOS', 139), @('NetBIOS', 137), @('NetBIOS', 138), @('RPC', 135),
        @('MSSQL', 1433), @('MySQL', 3306), @('PostgreSQL', 5432), @('Oracle', 1521),
        @('MongoDB', 27017), @('Redis', 6379), @('Elasticsearch', 9200), @('Memcached', 11211),
        @('SNMP', 161), @('SIP', 5060), @('mDNS', 5353), @('LLMNR', 5355), @('SSDP/UPnP', 1900)
    )
    $pPorts = @($Profile.Ports); $pRanges = @($Profile.Ranges)
    foreach ($m in $map) {
        $port = [int]$m[1]
        $has = ($pPorts -contains $port)
        if (-not $has) {
            foreach ($rg in $pRanges) { if ($port -ge [int]$rg.Start -and $port -le [int]$rg.End) { $has = $true; break } }
        }
        if ($has -and -not $labels.Contains([string]$m[0])) { $labels.Add([string]$m[0]) }
    }
    return $labels.ToArray()
}

function Get-RuleRecommendation {
    param(
        [object]$Rule, [object]$Profile,
        [bool]$SrcAny, [bool]$DstAny, [bool]$SvcAny, [bool]$SrcExt, [bool]$DstInt,
        [object[]]$RiskyLabels = $null
    )
    $labelSafe = $script:RecLabels.safe
    $labelCond = $script:RecLabels.conditional
    $labelDo   = $script:RecLabels.do_not_disable
    $labelUnk  = $script:RecLabels.unknown
    $action = [string]$Rule.Action

    # 1) ICMP — отдельный разбор по типам сообщений
    if ($Profile.HasIcmp) {
        if ($Profile.IcmpCore) {
            return [PSCustomObject]@{ Verdict = 'do_not_disable'; Label = $labelDo
                Why = 'Ядро ICMP: Destination Unreachable (в т.ч. Fragmentation Needed/PMTUD), Time Exceeded, Parameter Problem, для ICMPv6 — Packet Too Big, Router/Neighbor Discovery'
                Impact = 'Отключение ломает PMTUD (большие пакеты «зависают»), IPv6 neighbor discovery и диагностику; оставить включённым.'
                Basis = 'RFC 792, RFC 4443, RFC 4890, RFC 8201; Microsoft Learn (Windows Firewall ICMP)' }
        }
        if ($Profile.IcmpEcho) {
            return [PSCustomObject]@{ Verdict = 'safe'; Label = $labelSafe
                Why = 'ICMP Echo Request (ping): проверка доступности хоста. Входящий — удалённый ping/мониторинг; исходящий — команда ping с хоста.'
                Impact = 'Обычно безопасно отключать: перестанет работать только ping/диагностика доступности. Если внешние системы мониторят хост пингом — согласовать. На браузер, почту, файлы и БД не влияет.'
                Basis = 'RFC 792 (Echo), RFC 4443 (ICMPv6 Echo); Microsoft Learn' }
        }
        if ($Profile.IcmpLegacy) {
            return [PSCustomObject]@{ Verdict = 'safe'; Label = $labelSafe
                Why = 'Устаревшие ICMP-сообщения (Redirect / Timestamp / Address Mask)'
                Impact = 'Как правило, не нужны; блокировка Redirect даже полезна. Проверить, что правило не единственное для диагностики.'
                Basis = 'RFC 792; практика фильтрации ICMP' }
        }
        return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
            Why = 'ICMP без конкретного типа (ICMP Any / неклассифицированный)'
            Impact = 'Не отключать вслепую: проверить, какие типы разрешены. Если правило единственное для PMTUD/диагностики — оставить или заменить набором: Echo отдельно, ядро ICMP отдельно.'
            Basis = 'RFC 4890; Microsoft Learn' }
    }
    # 2) Deny-правила обычно не отключают
    if ($action -eq 'Deny') {
        return [PSCustomObject]@{ Verdict = 'do_not_disable'; Label = $labelDo
            Why = 'Правило запрета (Deny/Drop)'
            Impact = 'Отключение ослабит фильтрацию; убирать только вместе с заменяющим правилом и после проверки владельца.'
            Basis = 'Правило безопасности' }
    }
    # 3) Слишком широкое Accept
    if ($SrcAny -and $DstAny -and $SvcAny) {
        return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
            Why = 'Accept Any → Any → Any (слишком широкое правило)'
            Impact = 'Отключение может затронуть много трафика; правило нужно пересмотреть (сузить). Перед отключением проверить hit count, владельца и зависимости.'
            Basis = 'Эвристика широких правил' }
    }
    # 4) Сервисы повышенного риска
    if ($null -ne $RiskyLabels) { $risky = @($RiskyLabels) } else { $risky = @(Get-RiskyServiceLabels $Profile) }
    if ($risky.Count -gt 0) {
        $riskyTxt = ($risky -join ', ')
        if ($SrcExt -or $SrcAny) {
            return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
                Why = ("Сервис повышенного риска: {0}; источник внешний/Any" -f $riskyTxt)
                Impact = 'Если доступ не нужен — отключать (снизит риск). Если нужен — ограничить источником/VPN/бастионом и согласовать с владельцем; проверить hit count и мониторинг.'
                Basis = 'База рискованных портов/сервисов' }
        }
        return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
            Why = ("Сервис повышенного риска: {0}; источник внутренний" -f $riskyTxt)
            Impact = 'Нужен владельцу сервиса/администраторам; перед отключением проверить hit count и зависимые системы.'
            Basis = 'База рискованных портов/сервисов' }
    }
    # 5) Инфраструктурные сервисы
    if (Test-ProfileHasPort $Profile 53) {
        return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
            Why = 'DNS (53): клиенты → резолверы'
            Impact = 'Не отключать, если это единственное правило разрешения DNS: сломается резолвинг имён. Проверить владельца/резолверы.'
            Basis = 'Эвристика инфраструктурных сервисов' }
    }
    if (Test-ProfileHasPort $Profile 123) {
        return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
            Why = 'NTP (123): синхронизация времени'
            Impact = 'Не отключать без альтернативы: сбой времени ломает Kerberos/AD, журналы, TLS.'
            Basis = 'Эвристика инфраструктурных сервисов' }
    }
    if ($SrcAny -or $SrcExt) {
        if ((Test-ProfileHasPort $Profile 80) -or (Test-ProfileHasPort $Profile 443)) {
            return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
                Why = 'Веб-сервис (80/443), доступ из Any/внешнего источника'
                Impact = 'Отключать только если сервис не используется/не опубликован; проверить владельца и hit count.'
                Basis = 'База типовых сервисов' }
        }
        if ($SrcAny -or $DstAny) {
            return [PSCustomObject]@{ Verdict = 'conditional'; Label = $labelCond
                Why = 'Accept с Any в источнике или назначении'
                Impact = 'Широкое правило: отключать после проверки hit count и зависимостей; лучше сузить.'
                Basis = 'Эвристика широких правил' }
        }
    }
    return [PSCustomObject]@{ Verdict = 'unknown'; Label = $labelUnk
        Why = 'Нет данных о владельце и назначении сервиса'
        Impact = 'Проверить hit count, историю изменений, владельца и мониторинг; отключать в окно изменений с планом откатa.'
        Basis = 'По умолчанию' }
}

function Get-SimpleIpv4Set {
    param([string]$Value)
    $res = @{ Known = $false; IsAny = $false; Nets = @() }
    if ([string]::IsNullOrWhiteSpace($Value)) { return $res }
    if (Test-AnyValue $Value) { $res.Known = $true; $res.IsAny = $true; return $res }
    $s = $Value.Trim()
    $left = $s
    $nets = New-Object 'System.Collections.Generic.List[object]'
    foreach ($m in $script:RxRange.Matches($left)) {
        $u1 = Convert-Ipv4ToUInt64 $m.Groups[1].Value
        $u2 = Convert-Ipv4ToUInt64 $m.Groups[2].Value
        if ($null -eq $u1 -or $null -eq $u2) { return $res }
        if ($u1 -gt $u2) { $t = $u1; $u1 = $u2; $u2 = $t }
        $nets.Add(@{ Start = [uint64]$u1; End = [uint64]$u2 })
        $left = $left.Replace($m.Value, ' ')
    }
    foreach ($m in $script:RxCidr.Matches($left)) {
        $u = Convert-Ipv4ToUInt64 $m.Groups[1].Value
        $prefix = 0
        if ($null -eq $u -or -not [int]::TryParse($m.Groups[2].Value, [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32) { return $res }
        $hostBits = 32 - $prefix
        if ($hostBits -eq 0) { $mask = [uint64]4294967295 } else { $mask = [uint64]4294967295 - ((([uint64]1) -shl $hostBits) - 1) }
        $st = [uint64]($u -band $mask)
        $en = [uint64]($st -bor ([uint64]4294967295 - $mask))
        $nets.Add(@{ Start = $st; End = $en })
        $left = $left.Replace($m.Value, ' ')
    }
    foreach ($m in $script:RxIpv4.Matches($left)) {
        $u = Convert-Ipv4ToUInt64 $m.Value
        if ($null -eq $u) { return $res }
        $nets.Add(@{ Start = [uint64]$u; End = [uint64]$u })
        $left = $left.Replace($m.Value, ' ')
    }
    $rest = ($left -replace '[\s,;/&()\|\+]+', '')
    if ($rest -ne '' -or $nets.Count -eq 0) { return $res }
    $res.Known = $true
    $res.Nets = $nets.ToArray()
    return $res
}

function Test-AddressSetCovered {
    param([object]$Earlier, [object]$Later)
    if ($null -eq $Earlier -or $null -eq $Later) { return $false }
    if ($Later.IsAny) { return [bool]$Earlier.IsAny }
    if ($Earlier.IsAny) { return $true }
    if (-not ($Earlier.Known -and $Later.Known)) { return $false }
    foreach ($ln in @($Later.Nets)) {
        $cov = $false
        foreach ($en in @($Earlier.Nets)) {
            if ($en.Start -le $ln.Start -and $en.End -ge $ln.End) { $cov = $true; break }
        }
        if (-not $cov) { return $false }
    }
    return $true
}

function Test-ServiceCoveredByProfile {
    param([object]$Earlier, [object]$Later)
    if ($null -eq $Earlier -or $null -eq $Later) { return $false }
    if ($Earlier.IsAny) { return $true }
    if ($Later.IsAny) { return $false }
    $lp = @($Later.Protocols); $ep = @($Earlier.Protocols)
    if ($lp.Count -gt 0) {
        if ($ep.Count -eq 0) { return $false }
        foreach ($x in $lp) { if ($ep -notcontains $x) { return $false } }
    }
    $lPorts = @($Later.Ports); $lRanges = @($Later.Ranges)
    if ($lPorts.Count -eq 0 -and $lRanges.Count -eq 0) { return $false }
    foreach ($p in $lPorts) { if (-not (Test-ProfileHasPort $Earlier ([int]$p))) { return $false } }
    foreach ($r in $lRanges) {
        if (([int]$r.End - [int]$r.Start) -le 64) {
            for ($p = [int]$r.Start; $p -le [int]$r.End; $p++) { if (-not (Test-ProfileHasPort $Earlier $p)) { return $false } }
        } else {
            $ok = $false
            foreach ($er in @($Earlier.Ranges)) { if ([int]$er.Start -le [int]$r.Start -and [int]$er.End -ge [int]$r.End) { $ok = $true; break } }
            if (-not $ok) { return $false }
        }
    }
    return $true
}

function MdEsc {
    param([string]$s)
    if ($null -eq $s) { return '' }
    return ($s -replace '\|', '/' -replace '\r?\n', ' ')
}

function New-ExtendedReportHtml {
    param(
        [string]$Title,
        [object[]]$SummaryRows,
        [object[]]$AuditRows,
        [object[]]$Findings,
        [object[]]$IpMatches,
        [object[]]$CandidateRows,
        [object[]]$RiskyRows,
        [object[]]$RecRows,
        [hashtable]$Meta,
        [string]$Verdict,
        [string[]]$Warnings,
        [object[]]$DisabledRows = @(),
        [object[]]$NatRows = @(),
        [object[]]$NatPolicyRows = @(),
        [object]$ObjectsSummary = $null,
        [int]$ConfidenceHigh = 0,
        [int]$ConfidenceMedium = 0,
        [int]$ConfidenceUnknown = 0
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$sb.AppendLine('<title>' + (HtmlEnc $Title) + '</title><style>')
    [void]$sb.AppendLine('body{font-family:"Segoe UI",Arial,sans-serif;font-size:10pt;color:#111;margin:0;background:#f5f7fa}')
    [void]$sb.AppendLine('header{background:#1F4E79;color:#fff;padding:14px 22px}header h1{margin:0;font-size:18pt}header .meta{font-size:9pt;opacity:.9;margin-top:4px}')
    [void]$sb.AppendLine('nav{background:#fff;border-bottom:1px solid #d0d7de;padding:8px 22px;position:sticky;top:0;z-index:2;font-size:9pt}')
    [void]$sb.AppendLine('nav a{color:#1F4E79;margin-right:14px;text-decoration:none}main{padding:14px 22px 40px;max-width:1600px;margin:0 auto}')
    [void]$sb.AppendLine('section{background:#fff;border:1px solid #d0d7de;border-radius:6px;padding:12px 16px;margin:14px 0}')
    [void]$sb.AppendLine('h2{font-size:13pt;color:#1F4E79;margin:2px 0 8px}.verdict{background:#fff8e1;border-left:5px solid #d32f2f;padding:10px 14px;font-size:10.5pt;margin:8px 0}')
    [void]$sb.AppendLine('.note{font-size:8.5pt;color:#555;margin:6px 0}.kw{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}.kw div{background:#eef3f8;border:1px solid #c9d6e3;border-radius:5px;padding:6px 12px;font-size:9pt}.kw b{font-size:13pt;display:block}')
    [void]$sb.AppendLine('table{border-collapse:collapse;width:100%;table-layout:auto;margin:6px 0}th{background:#1F4E79;color:#fff;border:1px solid #5b7fa5;padding:4px 6px;text-align:left;font-size:8.5pt;position:sticky;top:36px}')
    [void]$sb.AppendLine('td{border:1px solid #c3cfdb;padding:4px 6px;vertical-align:top;font-size:8.5pt;word-wrap:break-word;overflow-wrap:anywhere}tr:nth-child(even) td{background:#f7fafc}')
    [void]$sb.AppendLine('.bad{color:#9c1c1c;font-weight:bold}.ok{color:#1b5e20;font-weight:bold}.empty{padding:6px;border:1px dashed #999;color:#555}')
    [void]$sb.AppendLine('.filter{margin:4px 0 8px;padding:4px 8px;width:340px;max-width:100%;font-size:9pt;border:1px solid #9fb3c8;border-radius:4px}')
    [void]$sb.AppendLine('pre.lim{white-space:pre-wrap;font:8.5pt Consolas,monospace;margin:0}details{margin:6px 0}summary{cursor:pointer;color:#1F4E79;font-weight:bold}')
    [void]$sb.AppendLine('.scroll{max-height:560px;overflow:auto}')
    [void]$sb.AppendLine('</style></head><body>')
    [void]$sb.AppendLine('<header><h1>' + (HtmlEnc $Title) + '</h1><div class="meta">')
    foreach ($k in @('Дата','HTML','ip.txt','Правил','Находок','Правил с IP-совпадениями')) {
        if ($Meta.ContainsKey($k)) { [void]$sb.AppendLine('<b>' + (HtmlEnc $k) + ':</b> ' + (HtmlEnc ([string]$Meta[$k])) + ' &nbsp; ') }
    }
    [void]$sb.AppendLine('</div></header>')
    [void]$sb.AppendLine('<nav><a href="#verdict">Итог</a><a href="#confidence">Градации</a><a href="#candidates">Кандидаты</a><a href="#risky">Рискованные</a><a href="#recommendations">Рекомендации</a><a href="#rules">Все правила</a><a href="#disabled">Отключённые</a><a href="#nat">NAT</a><a href="#objects">Объекты</a><a href="#findings">Findings</a><a href="#ipmatches">IP_Matches</a><a href="#limits">Ограничения</a></nav><main>')

    [void]$sb.AppendLine('<section id="verdict"><h2>Итог и вердикт</h2>')
    [void]$sb.AppendLine('<div class="verdict">' + (HtmlEnc $Verdict) + '</div>')
    [void]$sb.AppendLine('<div class="note">Рекомендации по отключению — эвристические, не приказ. Перед отключением правила проверьте владельца, hit count, мониторинг и зависимости; делайте экспорт/бэкап конфигурации и отключайте в окно изменений.</div>')
    [void]$sb.AppendLine('<table class="summary"><tr><th>Metric</th><th>Value</th><th>Description</th></tr>')
    foreach ($r in $SummaryRows) {
        $cls = ''
        if ([string]$r.Metric -match '^(RDP_ANY_TO_ANY|RDP_EXTERNAL_TO_INTERNAL|PERMISSIVE_ANY|UNREACHABLE|RULES_HIGH_RISK|STALE_CANDIDATES|TOTAL_FINDINGS)$') { $cls = ' class="bad"' }
        [void]$sb.AppendLine('<tr' + $cls + '><td>' + (HtmlEnc ([string]$r.Metric)) + '</td><td>' + (HtmlEnc ([string]$r.Value)) + '</td><td>' + (HtmlEnc ([string]$r.Description)) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table></section>')

    [void]$sb.AppendLine('<section id="confidence"><h2>Градации уверенности «бесполезности» (ничего не удаляется автоматически)</h2>')
    [void]$sb.AppendLine('<div class="note">Это рекомендации, а не приказ на удаление. <b>Наверняка бесполезно</b> — правило структурно лишнее (дубль, покрыто более ранним, недостижимо после Any/Any/Any). <b>Вероятно бесполезно</b> — 0 срабатываний, возраст старше 2 лет или битая ссылка на объект; счётчик hit count может не вестись, нужна проверка владельца. <b>Нельзя утверждать</b> — доказательств бесполезности нет (в т.ч. Deny и рискованные/широкие Accept). Отключённые (disabled) правила вынесены в отдельную секцию и в анализ не входят.</div>')
    [void]$sb.AppendLine(('<table><tr><th>Градация</th><th>Кол-во активных правил</th><th>Что значит</th></tr><tr><td>Наверняка бесполезно</td><td>{0}</td><td>Структурно лишнее: DUPLICATE (последующий), COVERED_BY_EARLIER, SHADOWED, UNREACHABLE</td></tr><tr><td>Вероятно бесполезно</td><td>{1}</td><td>UNUSED_ZERO_HIT / OLD_RULE / BROKEN_OBJECT_REFERENCE, но не Deny и не структурное</td></tr><tr><td>Нельзя утверждать</td><td>{2}</td><td>Доказательств бесполезности нет; проверять вручную</td></tr></table></section>' -f $ConfidenceHigh, $ConfidenceMedium, $ConfidenceUnknown))

    [void]$sb.AppendLine('<section id="candidates"><h2>Кандидаты на удаление / отключение (устаревшие и лишние)</h2>')
    [void]$sb.AppendLine('<div class="note">Сюда попадают правила с флагами: OLD_RULE (старше 2 лет, корзины 2–3 / 3–5 / &gt;5 лет), UNUSED_ZERO_HIT (hit count = 0; счётчик может не вестись/сбрасываться), SHADOWED, UNREACHABLE, DUPLICATE, COVERED_BY_EARLIER, BROKEN_OBJECT_REFERENCE. Кандидат «на удаление» — не автоматическое удаление: нужна проверка владельца и мониторинга. Правила с вердиктом «⛔ не отключать» оставлены даже если они старые.</div>')
    if (@($CandidateRows).Count -eq 0) { [void]$sb.AppendLine('<div class="empty">Кандидатов нет.</div>') }
    else {
        [void]$sb.AppendLine('<input class="filter" data-table="tblCand" placeholder="Фильтр по номеру/имени/сервису/флагам...">')
        [void]$sb.AppendLine('<div class="scroll"><table id="tblCand" class="filterable"><tr><th>№</th><th>Правило</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Hits</th><th>Изменено</th><th>Возраст</th><th>Флаги</th><th>Рекомендация</th><th>Вердикт</th></tr>')
        foreach ($r in $CandidateRows) {
            [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.HitCount)) + '</td><td>' + (HtmlEnc ([string]$r.Time)) + '</td><td>' + (HtmlEnc ([string]$r.AgeBucket)) + '</td><td>' + (HtmlEnc ([string]$r.Flags)) + '</td><td>' + (HtmlEnc ([string]$r.Recommendation)) + '</td><td>' + (HtmlEnc ([string]$r.VerdictLabel)) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table></div>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="risky"><h2>Рискованные и широкие правила (HIGH / MEDIUM)</h2>')
    if (@($RiskyRows).Count -eq 0) { [void]$sb.AppendLine('<div class="empty">Нет правил с риском HIGH/MEDIUM.</div>') }
    else {
        [void]$sb.AppendLine('<input class="filter" data-table="tblRisky" placeholder="Фильтр по номеру/имени/сервису...">')
        [void]$sb.AppendLine('<div class="scroll"><table id="tblRisky" class="filterable"><tr><th>Risk</th><th>№</th><th>Правило</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Флаги</th><th>Вердикт</th><th>Зачем / что сломается</th></tr>')
        foreach ($r in $RiskyRows) {
            $cls = if ($r.Risk -eq 'HIGH') { ' class="bad"' } else { '' }
            [void]$sb.AppendLine('<tr><td' + $cls + '>' + (HtmlEnc ([string]$r.Risk)) + '</td><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.Flags)) + '</td><td>' + (HtmlEnc ([string]$r.VerdictLabel)) + '</td><td>' + (HtmlEnc ([string]$r.Why)) + '<br><i>' + (HtmlEnc ([string]$r.Impact)) + '</i></td></tr>')
        }
        [void]$sb.AppendLine('</table></div>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="recommendations"><h2>Рекомендации по безопасности отключения</h2>')
    [void]$sb.AppendLine('<div class="note">Вердикты: ✅ можно отключать (обычно безопасно), ⚠️ условно (проверить/согласовать), ⛔ не отключать (сломает работу сети/ослабит защиту), ❓ неизвестно (нет данных о владельце). ICMP: Echo Request обычно можно отключать; ядро ICMP (Destination Unreachable/PMTUD, Time Exceeded, Parameter Problem, Packet Too Big, Router/Neighbor Discovery) — нельзя; ICMP без типа — проверить. Источники: RFC 792/4443/4890/8201, Microsoft Learn (дата проверки в отчёте).</div>')
    [void]$sb.AppendLine('<input class="filter" data-table="tblRec" placeholder="Фильтр: icmp, rdp, условно, не отключать...">')
    [void]$sb.AppendLine('<div class="scroll"><table id="tblRec" class="filterable"><tr><th>№</th><th>Правило</th><th>Service</th><th>Action</th><th>Вердикт</th><th>Зачем правило</th><th>Что сломается / что учесть</th><th>Основание</th></tr>')
    foreach ($r in $RecRows) {
        $cls = if ($r.VerdictCode -eq 'do_not_disable') { ' class="bad"' } elseif ($r.VerdictCode -eq 'safe') { ' class="ok"' } else { '' }
        [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td' + $cls + '>' + (HtmlEnc ([string]$r.VerdictLabel)) + '</td><td>' + (HtmlEnc ([string]$r.Why)) + '</td><td>' + (HtmlEnc ([string]$r.Impact)) + '</td><td>' + (HtmlEnc ([string]$r.Basis)) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table></div></section>')

    [void]$sb.AppendLine('<section id="rules"><h2>Полная таблица правил (активные; анализ по Original)</h2>')
    [void]$sb.AppendLine('<input class="filter" data-table="tblRules" placeholder="Фильтр по всем правилам...">')
    [void]$sb.AppendLine('<div class="scroll"><table id="tblRules" class="filterable"><tr><th>№</th><th>Правило</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Track</th><th>Hits</th><th>Изменено</th><th>Возраст</th><th>Risk</th><th>Флаги</th><th>Рекомендация</th><th>Вердикт</th><th>Уверенность</th></tr>')
    foreach ($r in $AuditRows) {
        [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.Track)) + '</td><td>' + (HtmlEnc ([string]$r.HitCount)) + '</td><td>' + (HtmlEnc ([string]$r.Time)) + '</td><td>' + (HtmlEnc ([string]$r.AgeBucket)) + '</td><td>' + (HtmlEnc ([string]$r.Risk)) + '</td><td>' + (HtmlEnc ([string]$r.Flags)) + '</td><td>' + (HtmlEnc ([string]$r.Recommendation)) + '</td><td>' + (HtmlEnc ([string]$r.VerdictLabel)) + '</td><td>' + (HtmlEnc ([string]$r.ConfidenceLabel)) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table></div></section>')

    [void]$sb.AppendLine('<section id="disabled"><h2>Отключённые правила (disabled в NO.) — отдельно, не анализируются</h2>')
    [void]$sb.AppendLine('<div class="note">Правила с «(disabled)» или префиксом D в колонке NO. исключены из анализа активных правил и не считаются кандидатами на удаление. Ничего не удаляется.</div>')
    if (@($DisabledRows).Count -eq 0) { [void]$sb.AppendLine('<div class="empty">Отключённых правил нет.</div>') }
    else {
        [void]$sb.AppendLine('<div class="scroll"><table><tr><th>№</th><th>Правило</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Track</th><th>Install On</th><th>Time</th><th>Comment</th><th>Translated Source</th><th>Translated Destination</th><th>Translated Service</th></tr>')
        foreach ($r in $DisabledRows) {
            [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.Track)) + '</td><td>' + (HtmlEnc ([string]$r.InstallOn)) + '</td><td>' + (HtmlEnc ([string]$r.Time)) + '</td><td>' + (HtmlEnc ([string]$r.Comment)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedSource)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedDestination)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedService)) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table></div>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="nat"><h2>NAT / Translated Packet (анализ правил — по Original, NAT — справочно)</h2>')
    [void]$sb.AppendLine(('<div class="note">Активных правил с Translated Packet, отличным от Original: {0}. Строк Address Translation Policy: {1}.</div>' -f @($NatRows).Count, @($NatPolicyRows).Count))
    if (@($NatRows).Count -eq 0) { [void]$sb.AppendLine('<div class="empty">Правил с NAT/Translated нет.</div>') }
    else {
        [void]$sb.AppendLine('<div class="scroll"><table><tr><th>№</th><th>Правило</th><th>Original Source</th><th>Original Destination</th><th>Original Service</th><th>Action</th><th>Translated Source</th><th>Translated Destination</th><th>Translated Service</th><th>Comment</th></tr>')
        foreach ($r in $NatRows) {
            [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedSource)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedDestination)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedService)) + '</td><td>' + (HtmlEnc ([string]$r.Comment)) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table></div>')
    }
    if (@($NatPolicyRows).Count -gt 0) {
        [void]$sb.AppendLine('<h2>Address Translation Policy</h2><div class="scroll"><table><tr><th>№</th><th>Original Source</th><th>Original Destination</th><th>Original Service</th><th>Translated Source</th><th>Translated Destination</th><th>Translated Service</th><th>Method</th><th>Install On</th><th>Comment</th></tr>')
        foreach ($r in $NatPolicyRows) {
            [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.OriginalSource)) + '</td><td>' + (HtmlEnc ([string]$r.OriginalDestination)) + '</td><td>' + (HtmlEnc ([string]$r.OriginalService)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedSource)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedDestination)) + '</td><td>' + (HtmlEnc ([string]$r.TranslatedService)) + '</td><td>' + (HtmlEnc ([string]$r.Method)) + '</td><td>' + (HtmlEnc ([string]$r.InstallOn)) + '</td><td>' + (HtmlEnc ([string]$r.Comment)) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table></div>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="objects"><h2>Объекты, пользователи, сервисы</h2>')
    if ($null -ne $ObjectsSummary) {
        [void]$sb.AppendLine('<table class="summary"><tr><th>Метрика</th><th>Значение</th></tr>' +
            '<tr><td>Network Objects (всего)</td><td>' + [string]$ObjectsSummary.Objects + '</td></tr>' +
            '<tr><td>из них групп</td><td>' + [string]$ObjectsSummary.ObjectGroups + '</td></tr>' +
            '<tr><td>Users</td><td>' + [string]$ObjectsSummary.Users + '</td></tr>' +
            '<tr><td>Групп пользователей</td><td>' + [string]$ObjectsSummary.UserGroups + '</td></tr>' +
            '<tr><td>Services</td><td>' + [string]$ObjectsSummary.Services + '</td></tr>' +
            '<tr><td>Сервисы с Match For Any</td><td>' + @($ObjectsSummary.ServicesMatchForAny).Count + '</td></tr></table>')
        $listRows = @(
            @('Сервисы с Match For Any', $ObjectsSummary.ServicesMatchForAny),
            @('Неиспользуемые объекты сети (нет ссылок в правилах и используемых группах)', $ObjectsSummary.UnusedObjects),
            @('Неиспользуемые пользователи', $ObjectsSummary.UnusedUsers),
            @('Неиспользуемые группы пользователей', $ObjectsSummary.UnusedUserGroups),
            @('Неиспользуемые сервисы', $ObjectsSummary.UnusedServices)
        )
        foreach ($lr in $listRows) {
            $items = @($lr[1])
            if ($items.Count -eq 0) { $txt = 'нет' } else { $txt = ($items -join ', ') }
            [void]$sb.AppendLine('<p><b>' + (HtmlEnc ([string]$lr[0])) + ':</b> ' + (HtmlEnc $txt) + '</p>')
        }
        [void]$sb.AppendLine('<div class="note">Неиспользуемость — по именам в колонках Original Source/Destination/Service активных и отключённых правил, с учётом вложенности Members. Это кандидаты на ручную проверку, не удаление.</div>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="findings"><h2>Findings (детали находок)</h2>')
    if (@($Findings).Count -eq 0) { [void]$sb.AppendLine('<div class="empty">Находок нет.</div>') }
    else {
        [void]$sb.AppendLine('<details open><summary>Находки: ' + @($Findings).Count + '</summary>')
        [void]$sb.AppendLine('<input class="filter" data-table="tblFind" placeholder="Фильтр по типу/правилу...">')
        [void]$sb.AppendLine('<div class="scroll"><table id="tblFind" class="filterable"><tr><th>RuleNumber</th><th>RuleName</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>FindingType</th><th>Details</th><th>MatchedIPComment</th></tr>')
        foreach ($r in $Findings) {
            [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.FindingType)) + '</td><td>' + (HtmlEnc ([string]$r.Details)) + '</td><td>' + (HtmlEnc ([string]$r.MatchedIPComment)) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table></div></details>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="ipmatches"><h2>IP_Matches (совпадения с ip.txt)</h2>')
    if (@($IpMatches).Count -eq 0) { [void]$sb.AppendLine('<div class="empty">Совпадений с IP из ip.txt нет.</div>') }
    else {
        [void]$sb.AppendLine('<table><tr><th>RuleNumber</th><th>RuleName</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>MatchedIP</th><th>Comment</th><th>MatchType</th></tr>')
        foreach ($r in $IpMatches) {
            [void]$sb.AppendLine('<tr><td>' + (HtmlEnc ([string]$r.RuleNumber)) + '</td><td>' + (HtmlEnc ([string]$r.RuleName)) + '</td><td>' + (HtmlEnc ([string]$r.Source)) + '</td><td>' + (HtmlEnc ([string]$r.Destination)) + '</td><td>' + (HtmlEnc ([string]$r.Service)) + '</td><td>' + (HtmlEnc ([string]$r.Action)) + '</td><td>' + (HtmlEnc ([string]$r.MatchedIP)) + '</td><td>' + (HtmlEnc ([string]$r.Comment)) + '</td><td>' + (HtmlEnc ([string]$r.MatchType)) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table>')
    }
    [void]$sb.AppendLine('</section>')

    [void]$sb.AppendLine('<section id="limits"><h2>Ограничения и что не проверено</h2><pre class="lim">')
    $lim = New-Object 'System.Collections.Generic.List[string]'
    $lim.Add('Отчёт — эвристический аудит выгрузки правил, не замена ручному анализу и не официальное заключение.')
    $lim.Add('Рекомендации по отключению (включая ICMP) — типовые; перед изменением проверьте владельца правила, hit count, мониторинг и зависимости, сделайте бэкап/экспорт конфигурации.')
    $lim.Add('UNUSED_ZERO_HIT: счётчики hit count могут не вестись, сбрасываться или не учитывать implicit deny — 0 срабатываний не доказывает ненужность.')
    $lim.Add('COVERED_BY_EARLIER: проверяется только для простых IPv4-адресов/CIDR/диапазонов/Any и числовых портов; правила с именами объектов и IPv6 не сравниваются.')
    if (-not $script:HasTrackColumn) { $lim.Add('В выгрузке не найден столбец TRACK/LOG — NO_LOGGING не проверяется.') }
    if (-not $script:HasHitColumn)   { $lim.Add('В выгрузке не найден столбец hit count — UNUSED_ZERO_HIT не проверяется.') }
    if (-not $script:HasTimeColumn)  { $lim.Add('В выгрузке не найден столбец даты изменения — OLD_RULE не проверяется.') }
    if (-not $known.HasObjects)      { $lim.Add('Таблицы объектов не найдены — BROKEN_OBJECT_REFERENCE не проверяется.') }
    if (@($Warnings).Count -gt 0) { foreach ($w in $Warnings) { $lim.Add('Warning: ' + $w) } }
    [void]$sb.AppendLine((HtmlEnc (($lim.ToArray()) -join "`n")))
    [void]$sb.AppendLine('</pre></section>')
    [void]$sb.AppendLine('</main><script>document.querySelectorAll("input.filter").forEach(function(inp){inp.addEventListener("input",function(){var id=inp.getAttribute("data-table");var tbl=document.getElementById(id);if(!tbl)return;var q=inp.value.toLowerCase();for(var i=1;i<tbl.rows.length;i++){var txt=tbl.rows[i].innerText.toLowerCase();tbl.rows[i].style.display=(!q||txt.indexOf(q)>=0)?"":"none";}});});</script></body></html>')
    return $sb.ToString()
}

function New-MarkdownReport {
    param(
        [string]$Title, [object[]]$SummaryRows, [object[]]$AuditRows, [object[]]$Findings,
        [object[]]$IpMatches, [object[]]$CandidateRows, [object[]]$RiskyRows, [object[]]$RecRows,
        [hashtable]$Meta, [string]$Verdict, [string[]]$Warnings, [int]$TopN,
        [object[]]$DisabledRows = @(), [object[]]$NatRows = @(), [object[]]$NatPolicyRows = @(),
        [object]$ObjectsSummary = $null, [int]$ConfidenceHigh = 0, [int]$ConfidenceMedium = 0, [int]$ConfidenceUnknown = 0
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('# ' + $Title)
    [void]$sb.AppendLine('')
    foreach ($k in @('Дата','HTML','ip.txt','Правил','Находок','Правил с IP-совпадениями')) {
        if ($Meta.ContainsKey($k)) { [void]$sb.AppendLine('- **' + $k + ':** ' + $Meta[$k]) }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Итог')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine($Verdict)
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Metric | Value | Description |')
    [void]$sb.AppendLine('|---|---:|---|')
    foreach ($r in $SummaryRows) { [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.Metric)) + ' | ' + (MdEsc ([string]$r.Value)) + ' | ' + (MdEsc ([string]$r.Description)) + ' |') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Градации уверенности «бесполезности» (ничего не удаляется автоматически)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Градация | Кол-во активных правил | Что значит |')
    [void]$sb.AppendLine('|---|---:|---|')
    [void]$sb.AppendLine('| Наверняка бесполезно | ' + $ConfidenceHigh + ' | Структурно лишнее: DUPLICATE (последующий), COVERED_BY_EARLIER, SHADOWED, UNREACHABLE |')
    [void]$sb.AppendLine('| Вероятно бесполезно | ' + $ConfidenceMedium + ' | UNUSED_ZERO_HIT / OLD_RULE / BROKEN_OBJECT_REFERENCE, но не Deny и не структурное |')
    [void]$sb.AppendLine('| Нельзя утверждать | ' + $ConfidenceUnknown + ' | Доказательств бесполезности нет (Deny, рискованные/широкие Accept и т.п.) |')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Кандидаты на удаление / отключение (устаревшие и лишние)')
    [void]$sb.AppendLine('')
    $candTop = @($CandidateRows | Select-Object -First ([Math]::Max($TopN, 20)))
    if ($candTop.Count -eq 0) { [void]$sb.AppendLine('Кандидатов нет.') }
    else {
        [void]$sb.AppendLine('| № | Правило | Source | Destination | Service | Action | Hits | Изменено | Возраст | Флаги | Рекомендация |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---:|---|---|---|---|')
        foreach ($r in $candTop) {
            [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.RuleNumber)) + ' | ' + (MdEsc ([string]$r.RuleName)) + ' | ' + (MdEsc ([string]$r.Source)) + ' | ' + (MdEsc ([string]$r.Destination)) + ' | ' + (MdEsc ([string]$r.Service)) + ' | ' + (MdEsc ([string]$r.Action)) + ' | ' + (MdEsc ([string]$r.HitCount)) + ' | ' + (MdEsc ([string]$r.Time)) + ' | ' + (MdEsc ([string]$r.AgeBucket)) + ' | ' + (MdEsc ([string]$r.Flags)) + ' | ' + (MdEsc ([string]$r.Recommendation)) + ' |')
        }
        if (@($CandidateRows).Count -gt $candTop.Count) { [void]$sb.AppendLine(''); [void]$sb.AppendLine('… всего кандидатов: ' + @($CandidateRows).Count + ' (полный список — в HTML/JSON/CSV).') }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Рискованные и широкие правила (HIGH/MEDIUM)')
    [void]$sb.AppendLine('')
    $riskyTop = @($RiskyRows | Select-Object -First ([Math]::Max($TopN, 20)))
    if ($riskyTop.Count -eq 0) { [void]$sb.AppendLine('Нет.') }
    else {
        [void]$sb.AppendLine('| Risk | № | Правило | Service | Action | Флаги | Вердикт | Зачем / что сломается |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
        foreach ($r in $riskyTop) {
            [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.Risk)) + ' | ' + (MdEsc ([string]$r.RuleNumber)) + ' | ' + (MdEsc ([string]$r.RuleName)) + ' | ' + (MdEsc ([string]$r.Service)) + ' | ' + (MdEsc ([string]$r.Action)) + ' | ' + (MdEsc ([string]$r.Flags)) + ' | ' + (MdEsc ([string]$r.VerdictLabel)) + ' | ' + (MdEsc ([string]$r.Why)) + ' — ' + (MdEsc ([string]$r.Impact)) + ' |')
        }
        if (@($RiskyRows).Count -gt $riskyTop.Count) { [void]$sb.AppendLine(''); [void]$sb.AppendLine('… всего: ' + @($RiskyRows).Count + ' (полный список — в HTML/JSON/CSV).') }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Рекомендации по безопасности отключения (включая ICMP)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Эвристические рекомендации, не приказ. Перед отключением проверьте владельца, hit count, мониторинг; сделайте экспорт конфигурации и план откатa.')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| № | Правило | Service | Action | Вердикт | Зачем правило | Что сломается / что учесть | Основание |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
    foreach ($r in @($RecRows | Select-Object -First 500)) {
        [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.RuleNumber)) + ' | ' + (MdEsc ([string]$r.RuleName)) + ' | ' + (MdEsc ([string]$r.Service)) + ' | ' + (MdEsc ([string]$r.Action)) + ' | ' + (MdEsc ([string]$r.VerdictLabel)) + ' | ' + (MdEsc ([string]$r.Why)) + ' | ' + (MdEsc ([string]$r.Impact)) + ' | ' + (MdEsc ([string]$r.Basis)) + ' |')
    }
    if (@($RecRows).Count -gt 500) { [void]$sb.AppendLine(''); [void]$sb.AppendLine('… показаны первые 500; полный список — в HTML/JSON.') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Находки по типам')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| FindingType | Кол-во |')
    [void]$sb.AppendLine('|---|---:|')
    foreach ($g in @($Findings | Group-Object FindingType | Sort-Object @{Expression='Count';Descending=$true}, Name)) { [void]$sb.AppendLine('| ' + (MdEsc $g.Name) + ' | ' + $g.Count + ' |') }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Отключённые правила (disabled в NO.) — отдельно, не анализируются')
    [void]$sb.AppendLine('')
    if (@($DisabledRows).Count -eq 0) { [void]$sb.AppendLine('Отключённых правил нет.') }
    else {
        [void]$sb.AppendLine('| № | Правило | Source | Destination | Service | Action | Track | Time | Comment |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|---|')
        foreach ($r in $DisabledRows) {
            [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.RuleNumber)) + ' | ' + (MdEsc ([string]$r.RuleName)) + ' | ' + (MdEsc ([string]$r.Source)) + ' | ' + (MdEsc ([string]$r.Destination)) + ' | ' + (MdEsc ([string]$r.Service)) + ' | ' + (MdEsc ([string]$r.Action)) + ' | ' + (MdEsc ([string]$r.Track)) + ' | ' + (MdEsc ([string]$r.Time)) + ' | ' + (MdEsc ([string]$r.Comment)) + ' |')
        }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## NAT / Translated Packet (анализ по Original; NAT — справочно)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine(('Активных правил с Translated Packet, отличным от Original: {0}. Строк Address Translation Policy: {1}.' -f @($NatRows).Count, @($NatPolicyRows).Count))
    [void]$sb.AppendLine('')
    $natMax = [Math]::Max($TopN, 30)
    if (@($NatRows).Count -eq 0) { [void]$sb.AppendLine('Правил с NAT/Translated нет.') }
    else {
        [void]$sb.AppendLine('| № | Правило | Original Source | Original Destination | Original Service | Action | Translated Source | Translated Destination | Translated Service |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|---|')
        foreach ($r in @($NatRows | Select-Object -First $natMax)) {
            [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.RuleNumber)) + ' | ' + (MdEsc ([string]$r.RuleName)) + ' | ' + (MdEsc ([string]$r.Source)) + ' | ' + (MdEsc ([string]$r.Destination)) + ' | ' + (MdEsc ([string]$r.Service)) + ' | ' + (MdEsc ([string]$r.Action)) + ' | ' + (MdEsc ([string]$r.TranslatedSource)) + ' | ' + (MdEsc ([string]$r.TranslatedDestination)) + ' | ' + (MdEsc ([string]$r.TranslatedService)) + ' |')
        }
        if (@($NatRows).Count -gt $natMax) { [void]$sb.AppendLine(''); [void]$sb.AppendLine(('… всего NAT-правил: {0} (полный список — в HTML/JSON/CSV).' -f @($NatRows).Count)) }
    }
    if (@($NatPolicyRows).Count -gt 0) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('### Address Translation Policy')
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('| № | Original Source | Original Destination | Original Service | Translated Source | Translated Destination | Translated Service | Method | Install On | Comment |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|---|---|')
        foreach ($r in $NatPolicyRows) {
            [void]$sb.AppendLine('| ' + (MdEsc ([string]$r.RuleNumber)) + ' | ' + (MdEsc ([string]$r.OriginalSource)) + ' | ' + (MdEsc ([string]$r.OriginalDestination)) + ' | ' + (MdEsc ([string]$r.OriginalService)) + ' | ' + (MdEsc ([string]$r.TranslatedSource)) + ' | ' + (MdEsc ([string]$r.TranslatedDestination)) + ' | ' + (MdEsc ([string]$r.TranslatedService)) + ' | ' + (MdEsc ([string]$r.Method)) + ' | ' + (MdEsc ([string]$r.InstallOn)) + ' | ' + (MdEsc ([string]$r.Comment)) + ' |')
        }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Объекты, пользователи, сервисы')
    [void]$sb.AppendLine('')
    if ($null -ne $ObjectsSummary) {
        $mfaTxt = if (@($ObjectsSummary.ServicesMatchForAny).Count -eq 0) { 'нет' } else { (@($ObjectsSummary.ServicesMatchForAny) -join ', ') }
        $unObj = if (@($ObjectsSummary.UnusedObjects).Count -eq 0) { 'нет' } else { (@($ObjectsSummary.UnusedObjects) -join ', ') }
        $unUsr = if (@($ObjectsSummary.UnusedUsers).Count -eq 0) { 'нет' } else { (@($ObjectsSummary.UnusedUsers) -join ', ') }
        $unGrp = if (@($ObjectsSummary.UnusedUserGroups).Count -eq 0) { 'нет' } else { (@($ObjectsSummary.UnusedUserGroups) -join ', ') }
        $unSvc = if (@($ObjectsSummary.UnusedServices).Count -eq 0) { 'нет' } else { (@($ObjectsSummary.UnusedServices) -join ', ') }
        [void]$sb.AppendLine('- **Network Objects:** ' + $ObjectsSummary.Objects + ' (групп: ' + $ObjectsSummary.ObjectGroups + ')')
        [void]$sb.AppendLine('- **Users:** ' + $ObjectsSummary.Users + ' (групп пользователей: ' + $ObjectsSummary.UserGroups + ')')
        [void]$sb.AppendLine('- **Services:** ' + $ObjectsSummary.Services)
        [void]$sb.AppendLine('- **Сервисы с Match For Any:** ' + $mfaTxt)
        [void]$sb.AppendLine('- **Неиспользуемые объекты сети:** ' + $unObj)
        [void]$sb.AppendLine('- **Неиспользуемые пользователи:** ' + $unUsr)
        [void]$sb.AppendLine('- **Неиспользуемые группы пользователей:** ' + $unGrp)
        [void]$sb.AppendLine('- **Неиспользуемые сервисы:** ' + $unSvc)
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Ограничения и что не проверено')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('- Отчёт — эвристический аудит выгрузки, не замена ручному анализу.')
    [void]$sb.AppendLine('- UNUSED_ZERO_HIT: счётчик может не вестись/сбрасываться — 0 не доказывает ненужность правила.')
    [void]$sb.AppendLine('- COVERED_BY_EARLIER: только простые IPv4/CIDR/диапазоны/Any и числовые порты; имена объектов и IPv6 не сравниваются.')
    foreach ($w in @($Warnings)) { [void]$sb.AppendLine('- ' + $w) }
    return $sb.ToString()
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

    Write-Host 'Подготовка HTML и поиск таблиц (вложенные таблицы, rowspan/colspan)...'
    $clean = $script:RxScriptStyle.Replace($html, ' ')
    $clean = $script:RxComment.Replace($clean, ' ')

    $tableList = @(Get-TableList -CleanHtml $clean)
    if ($tableList.Count -eq 0) { throw "В HTML не найдено ни одной таблицы <table>. Проверьте формат выгрузки." }
    $allTables = New-Object 'System.Collections.Generic.List[object]'
    foreach ($tl in $tableList) {
        $allTables.Add([PSCustomObject]@{ TableNo=$tl.TableNo; Attrs=$tl.Attrs; Rows=@($tl.Rows); HeaderIndex=-1; HeaderRows=1; Map=@{} })
    }

    $ruleCandidates = New-Object 'System.Collections.Generic.List[object]'
    foreach ($tbl in $allTables) {
        $rowsT = @($tbl.Rows)
        if ($rowsT.Count -lt 1) { continue }
        $tableProbe = ''
        if ($rowsT.Count -gt 1) { $tableProbe = ((@(Merge-HeaderRows -A $rowsT[0].Cells -B $rowsT[1].Cells)) -join ' ').ToLowerInvariant() }
        else { $tableProbe = ((@($rowsT[0].Cells)) -join ' ').ToLowerInvariant() }
        if ($tableProbe -match 'translated' -and $tableProbe -match 'original') { continue }
        $scan = [Math]::Min($rowsT.Count, 6)
        for ($ri = 0; $ri -lt $scan; $ri++) {
            $single = Get-ColumnMap -Cells $rowsT[$ri].Cells
            $isRuleHdr = ($single.ContainsKey('Source') -and $single.ContainsKey('Destination') -and ($single.ContainsKey('Action') -or $single.ContainsKey('Service')))
            if (-not $isRuleHdr) { continue }
            $chosenMap = $single
            $chosenRows = 1
            if ($ri + 1 -lt $rowsT.Count) {
                $nextIsData = $false
                if ($single.ContainsKey('RuleNumber')) {
                    $nrIdx = [int]$single['RuleNumber']
                    $nextCells = @($rowsT[$ri + 1].Cells)
                    if ($nrIdx -lt $nextCells.Count) { $nextIsData = Test-LooksLikeRuleNumber ([string]$nextCells[$nrIdx]) }
                }
                $merged = @(Merge-HeaderRows -A $rowsT[$ri].Cells -B $rowsT[$ri + 1].Cells)
                $cm = Get-ColumnMap -Cells $merged
                $cmOk = ($cm.ContainsKey('Source') -and $cm.ContainsKey('Destination') -and ($cm.ContainsKey('Action') -or $cm.ContainsKey('Service')))
                if ((-not $nextIsData) -and $cmOk -and $cm.Count -gt $single.Count) {
                    $chosenMap = $cm; $chosenRows = 2
                }
            }
            $tbl.HeaderIndex = $ri; $tbl.HeaderRows = $chosenRows; $tbl.Map = $chosenMap
            $ruleCandidates.Add($tbl)
            break
        }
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
    $hasTransColumns = ($map.ContainsKey('TranslatedSource') -or $map.ContainsKey('TranslatedDestination') -or $map.ContainsKey('TranslatedService'))
    if (-not $script:HasTrackColumn) { $script:Warnings.Add('Столбец TRACK/LOG не найден — NO_LOGGING не проверяется.') }
    if (-not $script:HasHitColumn)  { $script:Warnings.Add('Столбец hit count не найден — UNUSED_ZERO_HIT не проверяется.') }
    if (-not $script:HasTimeColumn) { $script:Warnings.Add('Столбец TIME/даты не найден — OLD_RULE не проверяется.') }
    if (-not $hasTransColumns) { $script:Warnings.Add('Колонки TRANSLATED PACKET не найдены — NAT/Translated в правилах не заполнен.') }

    # Правила (активные и отключённые — отдельно)
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $disabledRules = New-Object 'System.Collections.Generic.List[object]'
    $rows = @($rulesTable.Rows)
    $headerIdx = [int]$rulesTable.HeaderIndex
    $headerRows = [int]$rulesTable.HeaderRows
    if ($headerRows -lt 1) { $headerRows = 1 }
    $headerArr = @($rows[$headerIdx].Cells)
    if ($headerRows -ge 2 -and ($headerIdx + 1) -lt $rows.Count) {
        $headerArr = @(Merge-HeaderRows -A $rows[$headerIdx].Cells -B $rows[$headerIdx + 1].Cells)
    }
    $headerNorm = @($headerArr | ForEach-Object { Normalize-Value $_ })
    $order = 0; $disabledOrder = 0
    for ($ri = $headerIdx + $headerRows; $ri -lt $rows.Count; $ri++) {
        $cells = @($rows[$ri].Cells)
        $allEmpty = $true
        foreach ($c in $cells) { if (-not [string]::IsNullOrWhiteSpace($c)) { $allEmpty = $false; break } }
        if ($allEmpty) { continue }
        $firstVal = ''
        if ($cells.Count -gt 0) { $firstVal = (Normalize-Value ([string]$cells[0])) }
        if ($firstVal -in @('no','no.','number','rule','№')) { continue }
        $isRepeatHeader = $false
        if ($cells.Count -eq $headerNorm.Count -and $cells.Count -gt 0) {
            $same = $true
            for ($ci = 0; $ci -lt $cells.Count; $ci++) {
                if ((Normalize-Value ([string]$cells[$ci])) -ne $headerNorm[$ci]) { $same = $false; break }
            }
            $isRepeatHeader = $same
        }
        if ($isRepeatHeader) { continue }
        $rawNum = ''
        if ($map.ContainsKey('RuleNumber')) {
            $nidx = [int]$map['RuleNumber']
            if ($nidx -ge 0 -and $nidx -lt $cells.Count) { $rawNum = [string]$cells[$nidx] }
        }
        $isDisabled = Test-DisabledRuleNumber $rawNum
        $src = Get-CellByMap $cells $map 'Source'
        $dst = Get-CellByMap $cells $map 'Destination'
        $svc = Get-CellByMap $cells $map 'Service'
        $act = Get-CellByMap $cells $map 'Action'
        $rname = Get-CellByMap $cells $map 'RuleName'
        $tSrc = Get-CellByMap $cells $map 'TranslatedSource'
        $tDst = Get-CellByMap $cells $map 'TranslatedDestination'
        $tSvc = Get-CellByMap $cells $map 'TranslatedService'
        if ([string]::IsNullOrWhiteSpace($src) -and [string]::IsNullOrWhiteSpace($dst) -and [string]::IsNullOrWhiteSpace($svc) -and [string]::IsNullOrWhiteSpace($act) -and [string]::IsNullOrWhiteSpace($rname) -and [string]::IsNullOrWhiteSpace($tSrc) -and [string]::IsNullOrWhiteSpace($tDst) -and [string]::IsNullOrWhiteSpace($tSvc)) { continue }
        if ($isDisabled) { $disabledOrder++; $idxVal = $disabledOrder } else { $order++; $idxVal = $order }
        $rnum = $rawNum
        if ([string]::IsNullOrWhiteSpace($rnum)) { $rnum = [string]$idxVal }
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
        $hasNat = ((Test-TranslatedValuePresent $tSrc) -or (Test-TranslatedValuePresent $tDst) -or (Test-TranslatedValuePresent $tSvc))
        $ruleObj = [PSCustomObject]@{
            Index = $idxVal
            RuleNumber = $rnum
            RuleName = $rname
            Source = $src
            Destination = $dst
            Service = $svc
            ActionRaw = $act
            Action = $action
            Track = $track
            InstallOn = (Get-CellByMap $cells $map 'InstallOn')
            Comment = (Get-CellByMap $cells $map 'Comment')
            HitCountRaw = $hitRaw
            HitCount = $hit
            TimeRaw = $timeRaw
            Time = $timeVal
            TranslatedSource = $tSrc
            TranslatedDestination = $tDst
            TranslatedService = $tSvc
            HasNat = $hasNat
            Disabled = $isDisabled
            MfaServices = @()
            Profile = $null
            RiskyLabels = @()
            SimpleSrc = $null
            SimpleDst = $null
            SrcExactIps = @()
            SrcNetworks = @()
            DstExactIps = @()
            DstNetworks = @()
            ExactIps = @()
            Networks = @()
            MatchedIPComment = ''
            MatchedIPs = ''
            MatchedComments = ''
            MatchTypes = ''
            DupKey = ''
        }
        if ($isDisabled) { $disabledRules.Add($ruleObj) } else { $rules.Add($ruleObj) }
    }
    Write-Host ("Всего правил: {0}; активных: {1}; отключённых (disabled): {2}" -f ($rules.Count + $disabledRules.Count), $rules.Count, $disabledRules.Count)
    if ($rules.Count -eq 0 -and $disabledRules.Count -eq 0) { throw 'В таблице правил не найдено ни одной строки правила.' }

    # Остальные таблицы Check Point: Address Translation Policy, объекты, пользователи, сервисы
    $aux = Get-CpAuxTables -Tables $tableList -RulesTableNo $rulesTable.TableNo
    $knownNames = $aux.KnownNames
    $knownTokens = $aux.KnownTokens
    $objectsList = @($aux.Objects)
    $usersList = @($aux.Users)
    $servicesList = @($aux.Services)
    $natPolicyRows = @($aux.NatPolicy)
    $script:ObjectTablesFound = [int]$aux.ObjectTablesFound
    $known = [PSCustomObject]@{ HasObjects = ($script:ObjectTablesFound -gt 0); Names = $knownNames; Tokens = $knownTokens }
    if (-not $known.HasObjects) { $script:Warnings.Add('Таблицы объектов в HTML не найдены — BROKEN_OBJECT_REFERENCE пропущен.') }
    else { Write-Host ("Найдено таблиц объектов/пользователей/сервисов: {0}" -f $script:ObjectTablesFound) }
    Write-Host ("Объектов: {0}; пользователей: {1}; сервисов: {2}; строк NAT policy: {3}" -f $objectsList.Count, $usersList.Count, $servicesList.Count, $natPolicyRows.Count)

    # Извлечение IP/CIDR/диапазонов, профиль сервиса, Match For Any и рекомендации — один раз на правило
    foreach ($r in $rules) {
        $srcExact = @(Get-ExactIpObjects ([string]$r.Source)); $srcNets = @(Get-NetworkObjects ([string]$r.Source))
        $dstExact = @(Get-ExactIpObjects ([string]$r.Destination)); $dstNets = @(Get-NetworkObjects ([string]$r.Destination))
        $svcExact = @(Get-ExactIpObjects ([string]$r.Service)); $svcNets = @(Get-NetworkObjects ([string]$r.Service))
        $exact = @($srcExact + $dstExact + $svcExact)
        $nets = @($srcNets + $dstNets + $svcNets)
        $seenExact = @{}
        $exactOut = New-Object 'System.Collections.Generic.List[object]'
        foreach ($x in $exact) { if (-not $seenExact.ContainsKey($x.Display)) { $seenExact[$x.Display] = $true; $exactOut.Add($x) } }
        $seenNet = @{}
        $netOut = New-Object 'System.Collections.Generic.List[object]'
        foreach ($x in $nets) { if (-not $seenNet.ContainsKey($x.Display)) { $seenNet[$x.Display] = $true; $netOut.Add($x) } }
        $r.ExactIps = $exactOut.ToArray()
        $r.Networks = $netOut.ToArray()
        $profText = Resolve-ServiceText -Service ([string]$r.Service) -Services $servicesList
        $mfaList = New-Object 'System.Collections.Generic.List[string]'
        foreach ($so in $servicesList) {
            if ($so.MatchForAny -and (Test-NameTokenInText -Haystack ([string]$r.Service) -Name ([string]$so.Name))) { $mfaList.Add([string]$so.Name) }
        }
        $prof = Get-ServiceProfile $profText
        $r.MfaServices = $mfaList.ToArray()
        $r.Profile = $prof
        $r.RiskyLabels = @(Get-RiskyServiceLabels $prof)
        $r.SimpleSrc = Get-SimpleIpv4Set ([string]$r.Source)
        $r.SimpleDst = Get-SimpleIpv4Set ([string]$r.Destination)
        $r.SrcExactIps = $srcExact
        $r.SrcNetworks = $srcNets
        $r.DstExactIps = $dstExact
        $r.DstNetworks = $dstNets
    }

    # Быстрые структуры для сопоставления IP: точные записи по адресу + прочие (CIDR/диапазоны)
    $script:IpExactMap = @{}
    $script:IpOtherEntries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in $ipEntries) {
        if ($e.Kind -eq 'exact') {
            $k = [string]$e.Display
            if (-not $script:IpExactMap.ContainsKey($k)) { $script:IpExactMap[$k] = New-Object 'System.Collections.Generic.List[object]' }
            $script:IpExactMap[$k].Add($e)
        } else { $script:IpOtherEntries.Add($e) }
    }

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
    $priorAccept = New-Object 'System.Collections.Generic.List[object]'
    $priorDeny = New-Object 'System.Collections.Generic.List[object]'
    $coverageEnabled = ($rules.Count -le 4000)
    if (-not $coverageEnabled) { $script:Warnings.Add('COVERED_BY_EARLIER пропущен: правил больше 4000.') }
    $processed = 0
    foreach ($r in $rules) {
        $processed++
        $action = $r.Action
        $srcAny = Test-AnyValue $r.Source
        $dstAny = Test-AnyValue $r.Destination
        $svcAny = Test-AnyValue $r.Service
        $tripleAny = ($srcAny -and $dstAny -and $svcAny)
        $srcExt = Test-ExternalSource -Value $r.Source -ExactIps $r.SrcExactIps -Networks $r.SrcNetworks -IpEntries $ipEntries
        $dstInt = Test-InternalDestination -Value $r.Destination -ExactIps $r.DstExactIps -Networks $r.DstNetworks -IpEntries $ipEntries -IpBlocks $ipBlocks
        $flags = New-Object 'System.Collections.Generic.List[string]'
        $dupOf = $false
        $coveredBy = $null
        $ageBucket = ''
        $isOld = $false
        $hitZero = ($script:HasHitColumn -and $null -ne $r.HitCount -and $r.HitCount -eq 0)
        $extraRisky = @()
        $profile = $r.Profile
        $riskyLabels = @($r.RiskyLabels)
        $icmpSpecific = ($profile.HasIcmp -and ($profile.IcmpEcho -or $profile.IcmpCore -or $profile.IcmpLegacy))

        if ($action -eq 'Accept') {
            # A. RDP / удалённый доступ
            if (Test-RdpService $r.Service) {
                $detail = ('Сервис RDP/3389 в правиле Accept: "{0}".' -f $r.Service)
                if ($srcExt -and $dstInt) { $detail += ' Источник внешний/Any, назначение внутреннее.' }
                if ($srcAny -and $dstAny) { $detail += ' Источник и назначение — Any.' }
                Add-Finding -Rule $r -Type 'RDP' -Details $detail
                $flags.Add('RDP')
                if ($srcAny -and $dstAny) {
                    Add-Finding -Rule $r -Type 'RDP_ANY_TO_ANY' -Details 'RDP разрешён из Any в Any.'
                    $flags.Add('RDP_ANY_TO_ANY')
                } elseif ($srcExt -and $dstInt) {
                    Add-Finding -Rule $r -Type 'RDP_EXTERNAL_TO_INTERNAL' -Details 'RDP разрешён из внешнего источника (Any/внешний диапазон) во внутреннее назначение.'
                    $flags.Add('RDP_EXTERNAL_TO_INTERNAL')
                }
            } else {
                $remoteHits = @(Get-RemoteAccessServices $r.Service)
                if ($remoteHits.Count -gt 0) {
                    $detail = ('Удалённый доступ: {0}; сервис "{1}".' -f ($remoteHits -join ', '), $r.Service)
                    Add-Finding -Rule $r -Type 'REMOTE_ACCESS' -Details $detail
                    $flags.Add('REMOTE_ACCESS')
                    if ($srcExt -and ($dstInt -or $dstAny)) {
                        Add-Finding -Rule $r -Type 'REMOTE_ACCESS_EXTERNAL' -Details ('Удалённый доступ ({0}) из внешнего источника в {1}.' -f ($remoteHits -join ', '), $(if ($dstAny) { 'Any' } else { 'внутреннее назначение' }))
                        $flags.Add('REMOTE_ACCESS_EXTERNAL')
                    }
                }
            }

            # Рискованные сервисы (БД, RPC, SNMP, SIP, mDNS и т.п.; RDP/SSH/SMB и др. уже в RDP/REMOTE_ACCESS)
            $riskyLabels = @($r.RiskyLabels)
            $extraRisky = @($riskyLabels | Where-Object { $_ -notin @('RDP','SSH','Telnet','VNC','WinRM','SMB') })
            if ($extraRisky.Count -gt 0) {
                Add-Finding -Rule $r -Type 'RISKY_SERVICE' -Details ('Сервис повышенного риска: {0}.' -f ($extraRisky -join ', '))
                $flags.Add('RISKY_SERVICE')
            }
            $mfaUsed = @($r.MfaServices)
            if ($mfaUsed.Count -gt 0) {
                Add-Finding -Rule $r -Type 'MATCH_FOR_ANY' -Details ('Правило использует сервис с Match For Any: {0}.' -f ($mfaUsed -join ', '))
                $flags.Add('MATCH_FOR_ANY')
            }

            # C. Широкие правила
            if ($tripleAny) {
                Add-Finding -Rule $r -Type 'PERMISSIVE_ANY' -Details 'Правило Accept Any / Any / Any.'
                $flags.Add('PERMISSIVE_ANY')
            }
            if (($srcAny -or $dstAny) -and (-not $icmpSpecific) -and (-not (Test-SinglePortRestricted $r.Service))) {
                $which = @()
                if ($srcAny) { $which += 'SOURCE=Any' }
                if ($dstAny) { $which += 'DESTINATION=Any' }
                Add-Finding -Rule $r -Type 'TOO_WIDE' -Details ('Широкое правило Accept: {0}; сервис не ограничен одним портом: "{1}".' -f ($which -join ', '), $r.Service)
                $flags.Add('TOO_WIDE')
            }
            if ($script:HasTrackColumn) {
                $tr = ($r.Track -replace '\s+', ' ').Trim().ToLowerInvariant()
                if (-not $tr -or $tr -in @('none','no','off','disabled','false','-','—','–','нет','выкл','выключено')) {
                    Add-Finding -Rule $r -Type 'NO_LOGGING' -Details ('Accept-правило без логирования (TRACK="{0}").' -f $r.Track)
                    $flags.Add('NO_LOGGING')
                }
            }
            if ($anyDeny -ne $null) {
                Add-Finding -Rule $r -Type 'UNREACHABLE' -Details ('Недостижимо: выше есть правило #{0} ({1}) Any/Any/Any {2}.' -f $anyDeny.RuleNumber, $anyDeny.RuleName, $anyDeny.ActionRaw)
                $flags.Add('UNREACHABLE')
            } elseif ($anyAccept -ne $null) {
                Add-Finding -Rule $r -Type 'SHADOWED' -Details ('Покрыто более ранним правилом #{0} ({1}) Any/Any/Any Accept.' -f $anyAccept.RuleNumber, $anyAccept.RuleName)
                $flags.Add('SHADOWED')
            }
        }

        # B. Устаревшие
        if ($hitZero) {
            Add-Finding -Rule $r -Type 'UNUSED_ZERO_HIT' -Details ('Hit count = 0 (сырое значение: "{0}").' -f $r.HitCountRaw)
            $flags.Add('UNUSED_ZERO_HIT')
        }
        if ($script:HasTimeColumn -and $null -ne $r.Time) {
            $cutoff = $script:Now.AddYears(-2)
            if ($r.Time -lt $cutoff) {
                $isOld = $true
                if ($r.Time -lt $script:Now.AddYears(-5)) { $ageBucket = '>5 лет' }
                elseif ($r.Time -lt $script:Now.AddYears(-3)) { $ageBucket = '3–5 лет' }
                else { $ageBucket = '2–3 года' }
                Add-Finding -Rule $r -Type 'OLD_RULE' -Details ('Последнее изменение: {0:dd.MM.yyyy} (старше 2 лет; корзина: {1}).' -f $r.Time, $ageBucket)
                $flags.Add('OLD_RULE (' + $ageBucket + ')')
            }
        }
        if ($r.BrokenRefs.Count -gt 0) {
            Add-Finding -Rule $r -Type 'BROKEN_OBJECT_REFERENCE' -Details ('Не найдены в таблицах объектов выгрузки: {0}.' -f (($r.BrokenRefs | Select-Object -Unique) -join ', '))
            $flags.Add('BROKEN_OBJECT_REFERENCE')
        }
        $dupList = $null
        if ($dupMap.ContainsKey($r.DupKey)) { $dupList = $dupMap[$r.DupKey] }
        if ($null -ne $dupList -and $dupList.Count -gt 1) {
            $others = @()
            foreach ($dr in $dupList) { if ($dr.Index -ne $r.Index) { $others += ('#' + $dr.RuleNumber) } }
            Add-Finding -Rule $r -Type 'DUPLICATE' -Details ('Дубликат правила по Source/Destination/Service/Action; также: {0}.' -f ($others -join ', '))
            if ($dupList[0].Index -ne $r.Index) { $dupOf = $true }  # кандидат на удаление — только последующие дубли, первый оставляем
            $flags.Add('DUPLICATE')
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
            $flags.Add('POSSIBLE_GROUP_MATCH')
        }

        # Покрытие более ранним правилом с тем же действием (простые IPv4/CIDR/Any и числовые порты)
        # Оптимизация: в prior попадают только правила с известными/Any адресами; сравнение — только когда есть шанс покрытия.
        $rAddrOk = (($r.SimpleSrc.Known -or $r.SimpleSrc.IsAny) -and ($r.SimpleDst.Known -or $r.SimpleDst.IsAny))
        if ($coverageEnabled -and ($action -eq 'Accept' -or $action -eq 'Deny') -and -not $tripleAny -and $null -eq $anyAccept -and $null -eq $anyDeny) {
            if ($action -eq 'Accept') { $priorList = $priorAccept } else { $priorList = $priorDeny }
            foreach ($pr in $priorList) {
                if ((-not $rAddrOk) -and (-not ($pr.SimpleSrc.IsAny -or $pr.SimpleDst.IsAny))) { continue }
                if (-not (Test-AddressSetCovered $pr.SimpleSrc $r.SimpleSrc)) { continue }
                if (-not (Test-AddressSetCovered $pr.SimpleDst $r.SimpleDst)) { continue }
                if (-not (Test-ServiceCoveredByProfile $pr.Profile $profile)) { continue }
                $coveredBy = $pr; break
            }
            if ($null -ne $coveredBy) {
                Add-Finding -Rule $r -Type 'COVERED_BY_EARLIER' -Details ('Полностью покрыто более ранним правилом #{0} ({1}).' -f $coveredBy.RuleNumber, $coveredBy.RuleName)
                $flags.Add('COVERED_BY_EARLIER')
            }
            if ($rAddrOk) { $priorList.Add($r) }
        }

        # Рекомендация по безопасности отключения + строка аудита
        $rec = Get-RuleRecommendation -Rule $r -Profile $profile -SrcAny $srcAny -DstAny $dstAny -SvcAny $svcAny -SrcExt $srcExt -DstInt $dstInt -RiskyLabels $riskyLabels
        $staleNote = 'оставить'
        if ($rec.Verdict -eq 'do_not_disable') {
            $staleNote = 'оставить — критично для работы/защиты'
        } elseif ($dupOf -or ($flags -contains 'COVERED_BY_EARLIER')) {
            $staleNote = 'кандидат на удаление (дубль/перекрыто)'
        } elseif ($flags -contains 'SHADOWED' -or $flags -contains 'UNREACHABLE') {
            $staleNote = 'кандидат на удаление (недостижимо/перекрыто)'
        } elseif ($isOld -and $hitZero) {
            $staleNote = 'кандидат на удаление (устарело и 0 срабатываний)'
        } elseif ($isOld -or $hitZero) {
            $staleNote = 'проверить владельца'
        } elseif ($flags -contains 'BROKEN_OBJECT_REFERENCE') {
            $staleNote = 'проверить ссылки объектов'
        }
        # Градация уверенности «бесполезности» (эвристика, не приказ на удаление)
        $structural = ($dupOf -or ($flags -contains 'COVERED_BY_EARLIER') -or ($flags -contains 'SHADOWED') -or ($flags -contains 'UNREACHABLE'))
        if ($structural) {
            $confCode = 'high'; $confLabel = 'наверняка бесполезно (структурно лишнее)'
        } elseif ($rec.Verdict -ne 'do_not_disable' -and ($hitZero -or $isOld -or ($flags -contains 'BROKEN_OBJECT_REFERENCE'))) {
            $confCode = 'medium'; $confLabel = 'вероятно бесполезно (нужна проверка владельца)'
        } else {
            $confCode = 'unknown'; $confLabel = 'нельзя утверждать'
        }
        $isCritical = @($flags | Where-Object { $_ -in @('RDP_ANY_TO_ANY','RDP_EXTERNAL_TO_INTERNAL','REMOTE_ACCESS_EXTERNAL','PERMISSIVE_ANY','UNREACHABLE') }).Count -gt 0
        if ($isCritical -or ($action -eq 'Accept' -and $extraRisky.Count -gt 0 -and ($srcAny -or $srcExt))) { $risk = 'HIGH' }
        elseif ($rec.Verdict -eq 'conditional' -or $flags.Count -gt 0) { $risk = 'MEDIUM' }
        else { $risk = 'INFO' }
        $uniqueFlags = @($flags | Select-Object -Unique)
        $timeTxt = ''
        if ($null -ne $r.Time) { $timeTxt = $r.Time.ToString('dd.MM.yyyy') }
        $hitTxt = ''
        if ($null -ne $r.HitCount) { $hitTxt = [string]$r.HitCount } elseif ($r.HitCountRaw) { $hitTxt = [string]$r.HitCountRaw }
        $script:RuleAudit.Add([PSCustomObject]@{
            Index = $r.Index; RuleNumber = [string]$r.RuleNumber; RuleName = [string]$r.RuleName
            Source = [string]$r.Source; Destination = [string]$r.Destination; Service = [string]$r.Service
            Action = [string]$r.ActionRaw; Track = [string]$r.Track; HitCount = $hitTxt; Time = $timeTxt
            AgeBucket = $ageBucket; Risk = $risk; Flags = ($uniqueFlags -join '; ')
            Recommendation = $staleNote; VerdictCode = $rec.Verdict; VerdictLabel = $rec.Label
            Why = $rec.Why; Impact = $rec.Impact; Basis = $rec.Basis
            TranslatedSource = [string]$r.TranslatedSource; TranslatedDestination = [string]$r.TranslatedDestination; TranslatedService = [string]$r.TranslatedService
            Confidence = $confCode; ConfidenceLabel = $confLabel
        })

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
        'PERMISSIVE_ANY','TOO_WIDE','NO_LOGGING','DUPLICATE','RISKY_SERVICE','MATCH_FOR_ANY','COVERED_BY_EARLIER',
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
        'RISKY_SERVICE' = 'Сервис повышенного риска (БД/RPC/SNMP/SIP/mDNS и т.п.) в Accept'
        'MATCH_FOR_ANY' = 'Правило использует сервис с Match For Any'
        'COVERED_BY_EARLIER' = 'Полностью покрыто более ранним правилом (простые IPv4/CIDR/порты)'
    }
    $summaryRows = New-Object 'System.Collections.Generic.List[object]'
    $auditRows = $script:RuleAudit.ToArray()
    $activeCount = $rules.Count
    $disabledCount = $disabledRules.Count
    $totalRules = $activeCount + $disabledCount
    $confidenceHigh = @($auditRows | Where-Object { $_.Confidence -eq 'high' }).Count
    $confidenceMedium = @($auditRows | Where-Object { $_.Confidence -eq 'medium' }).Count
    $confidenceUnknown = @($auditRows | Where-Object { $_.Confidence -eq 'unknown' }).Count
    $disabledRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($dr in $disabledRules) {
        $disabledRows.Add([PSCustomObject]@{
            RuleNumber=[string]$dr.RuleNumber; RuleName=[string]$dr.RuleName; Source=[string]$dr.Source; Destination=[string]$dr.Destination
            Service=[string]$dr.Service; Action=[string]$dr.ActionRaw; Track=[string]$dr.Track; InstallOn=[string]$dr.InstallOn
            Time=[string]$dr.TimeRaw; Comment=[string]$dr.Comment; TranslatedSource=[string]$dr.TranslatedSource
            TranslatedDestination=[string]$dr.TranslatedDestination; TranslatedService=[string]$dr.TranslatedService
            Reason='Отключено вручную (disabled в NO.) — не анализируется как активное; удаление не рекомендуется без проверки'
        })
    }
    $natRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rr in $rules) {
        if (-not $rr.HasNat) { continue }
        $natRows.Add([PSCustomObject]@{
            RuleNumber=[string]$rr.RuleNumber; RuleName=[string]$rr.RuleName; Source=[string]$rr.Source; Destination=[string]$rr.Destination
            Service=[string]$rr.Service; Action=[string]$rr.ActionRaw; TranslatedSource=[string]$rr.TranslatedSource
            TranslatedDestination=[string]$rr.TranslatedDestination; TranslatedService=[string]$rr.TranslatedService; Comment=[string]$rr.Comment
        })
    }
    $objectsSummary = Get-ObjectsSummary -Rules $rules.ToArray() -DisabledRules $disabledRules.ToArray() -Objects $objectsList -Users $usersList -Services $servicesList
    $summaryRows.Add([PSCustomObject]@{ Metric='GENERATED_AT'; Value=$script:Now.ToString('yyyy-MM-dd HH:mm'); Description='Дата формирования отчёта' })
    $summaryRows.Add([PSCustomObject]@{ Metric='HTML_FILE'; Value=[string]$HtmlFull; Description='Путь к HTML-выгрузке' })
    $summaryRows.Add([PSCustomObject]@{ Metric='IP_FILE'; Value=[string]$IpFull; Description='Путь к ip.txt' })
    $summaryRows.Add([PSCustomObject]@{ Metric='TOTAL_RULES'; Value=[string]$totalRules; Description='Всего правил в таблице (активные + отключённые)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='ACTIVE_RULES'; Value=[string]$activeCount; Description='Активных правил (анализируются)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='DISABLED_RULES'; Value=[string]$disabledCount; Description='Отключённых правил (disabled в NO.; отдельная секция, не анализируются)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='NAT_RULES'; Value=[string]$natRows.Count; Description='Активных правил с Translated Packet (NAT), отличным от Original' })
    $summaryRows.Add([PSCustomObject]@{ Metric='TOTAL_FINDINGS'; Value=[string]$findings.Count; Description='Всего находок (строк Findings)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='IP_MATCH_RULES'; Value=[string]$ipMatchRowsArr.Count; Description='Правил с IP из ip.txt' })
    $summaryRows.Add([PSCustomObject]@{ Metric='IP_FILE_ENTRIES'; Value=[string]$ipEntries.Count; Description='Записей IP в ip.txt (точные/CIDR/диапазоны)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OBJECT_TABLES_FOUND'; Value=[string]$script:ObjectTablesFound; Description='Таблиц объектов/пользователей/сервисов в HTML' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OBJECTS_COUNT'; Value=[string]$objectsSummary.Objects; Description='Объектов сети (Network Objects)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OBJECT_GROUPS'; Value=[string]$objectsSummary.ObjectGroups; Description='Групп среди Network Objects' })
    $summaryRows.Add([PSCustomObject]@{ Metric='USERS_COUNT'; Value=[string]$objectsSummary.Users; Description='Пользователей (Users)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='SERVICES_COUNT'; Value=[string]$objectsSummary.Services; Description='Сервисов (Services)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='SERVICES_MATCH_FOR_ANY'; Value=[string]@($objectsSummary.ServicesMatchForAny).Count; Description='Сервисов с Match For Any = Yes' })
    $summaryRows.Add([PSCustomObject]@{ Metric='UNUSED_OBJECTS'; Value=[string]@($objectsSummary.UnusedObjects).Count; Description='Неиспользуемых объектов сети (нет ссылок в правилах/группах)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='UNUSED_USERS'; Value=[string]@($objectsSummary.UnusedUsers).Count; Description='Неиспользуемых пользователей' })
    $summaryRows.Add([PSCustomObject]@{ Metric='UNUSED_SERVICES'; Value=[string]@($objectsSummary.UnusedServices).Count; Description='Неиспользуемых сервисов' })
    $summaryRows.Add([PSCustomObject]@{ Metric='NAT_POLICY_RULES'; Value=[string]@($natPolicyRows).Count; Description='Строк Address Translation Policy' })

    # Расширенные итоги: риск, кандидаты на удаление, возраст правил
    $candidateRows = @($auditRows | Where-Object { $_.Recommendation -like 'кандидат*' -or $_.Recommendation -like 'проверить*' } | Sort-Object @{Expression={ if ($_.Recommendation -like 'кандидат*') { 0 } else { 1 } }}, @{Expression={ try { [int]($_.RuleNumber -replace '[^0-9]','') } catch { 99999 } }})
    $riskyRows = @($auditRows | Where-Object { $_.Risk -in @('HIGH','MEDIUM') } | Sort-Object @{Expression={ if ($_.Risk -eq 'HIGH') { 0 } else { 1 } }}, @{Expression={ try { [int]($_.RuleNumber -replace '[^0-9]','') } catch { 99999 } }})
    $recRows = @($auditRows)
    $highCount = @($auditRows | Where-Object { $_.Risk -eq 'HIGH' }).Count
    $medCount = @($auditRows | Where-Object { $_.Risk -eq 'MEDIUM' }).Count
    $candCount = @($auditRows | Where-Object { $_.Recommendation -like 'кандидат на удаление*' }).Count
    $checkCount = @($auditRows | Where-Object { $_.Recommendation -like 'проверить*' }).Count
    $old23 = @($auditRows | Where-Object { $_.AgeBucket -eq '2–3 года' }).Count
    $old35 = @($auditRows | Where-Object { $_.AgeBucket -eq '3–5 лет' }).Count
    $old5p = @($auditRows | Where-Object { $_.AgeBucket -eq '>5 лет' }).Count
    $riskScore = [Math]::Min(100, ($highCount * 12 + $medCount * 2 + $candCount * 4))
    if ($highCount -gt 0) {
        $verdictText = ("ВЫСОКИЙ РИСК: правил HIGH — {0}, кандидатов на удаление — {1}, «проверить владельца» — {2}. Сначала разобрать HIGH (RDP/удалённый доступ из внешних/Any, Any/Any/Any Accept, недостижимые), затем устаревшие и неиспользуемые. Оценка риска: {3}/100 (эвристика)." -f $highCount, $candCount, $checkCount, $riskScore)
    } elseif ($medCount -gt 0) {
        $verdictText = ("Критичных правил не найдено; замечаний среднего риска — {0}, кандидатов на чистку — {1}, «проверить владельца» — {2}. Оценка риска: {3}/100 (эвристика)." -f $medCount, $candCount, $checkCount, $riskScore)
    } else {
        $verdictText = ("Явных проблем не найдено. Оценка риска: {0}/100 (эвристика)." -f $riskScore)
    }
    $summaryRows.Add([PSCustomObject]@{ Metric='RULES_HIGH_RISK'; Value=[string]$highCount; Description='Правил с риском HIGH' })
    $summaryRows.Add([PSCustomObject]@{ Metric='RULES_MEDIUM_RISK'; Value=[string]$medCount; Description='Правил с риском MEDIUM' })
    $summaryRows.Add([PSCustomObject]@{ Metric='STALE_CANDIDATES'; Value=[string]$candCount; Description='Кандидатов на удаление (устарело+0 hit, дубль, перекрыто, недостижимо)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='STALE_CHECK_OWNER'; Value=[string]$checkCount; Description='Правил «проверить владельца»' })
    $summaryRows.Add([PSCustomObject]@{ Metric='CONFIDENCE_HIGH'; Value=[string]$confidenceHigh; Description='Наверняка бесполезно (структурно лишнее: дубль/перекрыто/недостижимо)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='CONFIDENCE_MEDIUM'; Value=[string]$confidenceMedium; Description='Вероятно бесполезно (0 hit / старше 2 лет / битая ссылка; проверить владельца)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='CONFIDENCE_UNKNOWN'; Value=[string]$confidenceUnknown; Description='Нельзя утверждать (нет доказательств бесполезности)' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OLD_2_3Y'; Value=[string]$old23; Description='OLD_RULE: 2–3 года' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OLD_3_5Y'; Value=[string]$old35; Description='OLD_RULE: 3–5 лет' })
    $summaryRows.Add([PSCustomObject]@{ Metric='OLD_5Y_PLUS'; Value=[string]$old5p; Description='OLD_RULE: старше 5 лет' })
    $summaryRows.Add([PSCustomObject]@{ Metric='RISK_SCORE'; Value=[string]$riskScore; Description='Оценка риска 0–100 (эвристика: HIGH*12 + MEDIUM*2 + кандидаты*4)' })
    foreach ($t in $typeOrder) {
        $cnt = @($findings | Where-Object { $_.FindingType -eq $t }).Count
        $summaryRows.Add([PSCustomObject]@{ Metric=$t; Value=[string]$cnt; Description=$typeDescriptions[$t] })
    }

    $meta = @{
        'Дата' = $script:Now.ToString('dd.MM.yyyy HH:mm')
        'HTML' = $HtmlFull
        'ip.txt' = $IpFull
        'Правил' = [string]$totalRules
        'Находок' = [string]$findings.Count
        'Правил с IP-совпадениями' = [string]$ipMatchRowsArr.Count
    }
    $reportTitle = 'Аудит правил межсетевого экрана'
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    $htmlReport = New-ExtendedReportHtml -Title $reportTitle -SummaryRows $summaryRows.ToArray() -AuditRows $auditRows -Findings $findings -IpMatches $ipMatchRowsArr -CandidateRows $candidateRows -RiskyRows $riskyRows -RecRows $recRows -Meta $meta -Verdict $verdictText -Warnings $script:Warnings.ToArray() -DisabledRows $disabledRows.ToArray() -NatRows $natRows.ToArray() -NatPolicyRows $natPolicyRows -ObjectsSummary $objectsSummary -ConfidenceHigh $confidenceHigh -ConfidenceMedium $confidenceMedium -ConfidenceUnknown $confidenceUnknown
    $htmlReportPath = $OutBase + '-report.html'
    [System.IO.File]::WriteAllText($htmlReportPath, $htmlReport, $utf8Bom)
    Write-Host ("HTML-отчёт: {0}" -f $htmlReportPath)

    $mdReportPath = $OutBase + '-summary.md'
    [System.IO.File]::WriteAllText($mdReportPath, (New-MarkdownReport -Title $reportTitle -SummaryRows $summaryRows.ToArray() -AuditRows $auditRows -Findings $findings -IpMatches $ipMatchRowsArr -CandidateRows $candidateRows -RiskyRows $riskyRows -RecRows $recRows -Meta $meta -Verdict $verdictText -Warnings $script:Warnings.ToArray() -TopN $TopN -DisabledRows $disabledRows.ToArray() -NatRows $natRows.ToArray() -NatPolicyRows $natPolicyRows -ObjectsSummary $objectsSummary -ConfidenceHigh $confidenceHigh -ConfidenceMedium $confidenceMedium -ConfidenceUnknown $confidenceUnknown), $utf8Bom)
    Write-Host ("Markdown-отчёт: {0}" -f $mdReportPath)

    $missingCols = @()
    if (-not $script:HasTrackColumn) { $missingCols += 'TRACK/LOG' }
    if (-not $script:HasHitColumn)   { $missingCols += 'hit count' }
    if (-not $script:HasTimeColumn)  { $missingCols += 'Time/date' }
    if (-not $known.HasObjects)      { $missingCols += 'object tables' }
    $jsonPath = $OutBase + '.json'
    $jsonObj = [ordered]@{
        meta = [ordered]@{
            generated_at = $script:Now.ToString('yyyy-MM-dd HH:mm'); html_file = [string]$HtmlFull; ip_file = [string]$IpFull
            total_rules = [int]$totalRules; active_rules = [int]$activeCount; disabled_rules = [int]$disabledCount; nat_rules = [int]$natRows.Count
            total_findings = [int]$findings.Count; ip_match_rules = [int]$ipMatchRowsArr.Count
            high_risk = [int]$highCount; medium_risk = [int]$medCount; stale_candidates = [int]$candCount; risk_score = [int]$riskScore
            missing_columns = @($missingCols); warnings = @($script:Warnings.ToArray()); verdict = $verdictText
        }
        verdict = $verdictText
        summary = @($summaryRows.ToArray())
        rules = @($auditRows)
        recommendations = @($recRows)
        findings = @($findings)
        ip_matches = @($ipMatchRowsArr)
        disabled_rules = @($disabledRows.ToArray())
        nat_rules = @($natRows.ToArray())
        nat_policy = @($natPolicyRows)
        objects_summary = $objectsSummary
    }
    $jsonText = $jsonObj | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($jsonPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ("JSON-отчёт: {0}" -f $jsonPath)

    # CSV всегда (машиночитаемые таблицы): summary, findings, ip-matches, rules, recommendations
    Write-CsvFile -Path ($OutBase + '-summary.csv') -Rows $summaryRows.ToArray() -Columns @('Metric','Value','Description')
    Write-CsvFile -Path ($OutBase + '-findings.csv') -Rows $findings -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','FindingType','Details','MatchedIPComment')
    Write-CsvFile -Path ($OutBase + '-ip-matches.csv') -Rows $ipMatchRowsArr -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','MatchedIP','Comment','MatchType')
    Write-CsvFile -Path ($OutBase + '-rules.csv') -Rows $auditRows -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','Track','HitCount','Time','AgeBucket','Risk','Flags','Recommendation','VerdictCode','VerdictLabel','Why','Impact','Basis','TranslatedSource','TranslatedDestination','TranslatedService','Confidence','ConfidenceLabel')
    Write-CsvFile -Path ($OutBase + '-recommendations.csv') -Rows $recRows -Columns @('RuleNumber','RuleName','Service','Action','Risk','Recommendation','VerdictCode','VerdictLabel','Why','Impact','Basis','Confidence','ConfidenceLabel')
    Write-CsvFile -Path ($OutBase + '-nat.csv') -Rows $natRows.ToArray() -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','TranslatedSource','TranslatedDestination','TranslatedService','Comment')
    Write-CsvFile -Path ($OutBase + '-disabled.csv') -Rows $disabledRows.ToArray() -Columns @('RuleNumber','RuleName','Source','Destination','Service','Action','Track','InstallOn','Time','Comment','TranslatedSource','TranslatedDestination','TranslatedService','Reason')
    Write-Host ("CSV: {0}-summary.csv, -findings.csv, -ip-matches.csv, -rules.csv, -recommendations.csv, -nat.csv, -disabled.csv" -f $OutBase)

    $anyOutput = $false
    $pdfPath = $OutBase + '.pdf'
    $xlsxPath = $OutBase + '.xlsx'
    $pdfOk = $false

    # 1) PDF через Word COM (HTML → PDF)
    if ($SkipOffice) {
        $script:Warnings.Add('Word/Excel COM пропущены (-SkipOffice).')
    } else {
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
                $msg = "Excel через Excel COM не создан: $($_.Exception.Message) (строка $($_.InvocationInfo.ScriptLineNumber))"
                $script:Warnings.Add($msg)
                Write-Warning $msg
            }
        }
    }

    }  # конец блока -not $SkipOffice

    # 3) CSV fallback (если ни PDF, ни Excel не получились)
    if (-not $anyOutput -and -not $SkipOffice) {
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
    Write-Host ("ВЕРДИКТ: {0}" -f $verdictText) -ForegroundColor Cyan
    Write-Host ("Правил: {0}; HIGH: {1}; MEDIUM: {2}; кандидатов на удаление: {3}; «проверить владельца»: {4}; находок: {5}; IP-совпадений: {6}." -f $rules.Count, $highCount, $medCount, $candCount, $checkCount, $findings.Count, $ipMatchRowsArr.Count) -ForegroundColor Cyan
    Write-Host ("Файлы: {0}; {1}; {2}; {3}-*.csv" -f $htmlReportPath, $mdReportPath, $jsonPath, $OutBase)
    Write-Host ("Топ устаревших/лишних (до {0}):" -f $TopN)
    foreach ($c in @($candidateRows | Select-Object -First $TopN)) {
        Write-Host ("  #{0} {1} | {2} → {3} | флаги: {4}" -f $c.RuleNumber, $c.RuleName, $c.Service, $c.Recommendation, $c.Flags)
    }
    Write-Host ("Топ рискованных (до {0}):" -f $TopN)
    foreach ($c in @($riskyRows | Select-Object -First $TopN)) {
        Write-Host ("  [{0}] #{1} {2} | {3} → {4}" -f $c.Risk, $c.RuleNumber, $c.RuleName, $c.Service, $c.VerdictLabel)
    }
    exit 0
}
catch {
    Write-Host ''
    Write-Host ("ОШИБКА: " + $_.Exception.Message) -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
    exit 1
}
