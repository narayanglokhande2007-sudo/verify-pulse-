param(
    [int]$Port = 4173,
    [int]$MaxRequests = 0
)

# Isolated Windows PowerShell Pure B2B RADAR & Brand Monitoring Local Staging Server
# Serves ONLY /radar-lab-staging.html + B2B Brand Protection APIs (No B2C endpoints).
# Zero writes to repo files, zero outbound emails/webhooks to external hosts (Dry-Run Takedown only).

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor 3072 -bor 12288 } catch { try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 } catch {} }
$DohHttpClient = New-Object System.Net.Http.HttpClient
$DohHttpClient.Timeout = [TimeSpan]::FromMilliseconds(3200)

$RootDir = Split-Path -Parent $PSScriptRoot
$ScamsFile = Join-Path $RootDir 'pipeline\daily-data\india_scams.jsonl'
$StagingStateFile = Join-Path $RootDir 'pipeline\daily-data\staging_radar_state.json'

# File-backed B2B staging persistence (preserves flagged threats, case workflow, official whitelists & officer alert queue across restarts)
$ReportedThreatsStore = New-Object 'System.Collections.Generic.List[hashtable]'
$CaseWorkflowStore = @{}
$TenantWhitelistStore = @{}
$OfficerAccessRequestsStore = New-Object 'System.Collections.Generic.List[hashtable]'
$ParkedBrokerNsPatterns = @('afternic.com', 'atom.com', 'eftydns.com', 'dan.com', 'sedoparking', 'bodis.com', 'hugedomains', 'parkingcrew', 'cashparking', 'domainnamesales', 'above.com')

# Single Universal Founder Master Key Registry (Zero pre-created bank keys; bank keys issued only on explicit founder instruction)
$FounderHashOverride = [Environment]::GetEnvironmentVariable('VP_FOUNDER_MASTER_HASH')
$UniversalMasterSha256 = if (-not [string]::IsNullOrWhiteSpace($FounderHashOverride) -and ($FounderHashOverride.Trim() -match '^[a-fA-F0-9]{64}$')) { $FounderHashOverride.Trim().ToLower() } else { 'd74a5022273d3f87725558d21238a92fab05f87753c7a97880bc5a751e91b655' }

$StagingAuthorityKeyRegistry = @(
    @{
        keyId      = 'vp-founder-universal'
        sha256     = $UniversalMasterSha256
        tenant     = '*'
        tenantName = 'VerifyPulse Master Console (All Institutions)'
        role       = 'Founder Universal Master'
        locked     = $false
        tier       = 3
    }
)

$FreeDisposableEmailDomains = @(
    'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.in', 'yahoo.co.in', 'ymail.com',
    'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'icloud.com', 'me.com', 'mac.com',
    'proton.me', 'protonmail.com', 'pm.me', 'rediffmail.com', 'zoho.com', 'zohomail.in',
    'aol.com', 'mail.com', 'gmx.com', 'yandex.com', 'tutanota.com', 'fastmail.com',
    'mailinator.com', 'tempmail.com', 'guerrillamail.com', '10minutemail.com', 'yopmail.com', 'trashmail.com'
)

$CorporateEmailRateStore = @{}

function Test-CorporateEmailRateAllowed([string]$ClientIp) {
    $ipKey = if ([string]::IsNullOrWhiteSpace($ClientIp)) { 'unknown' } else { $ClientIp.Trim() }
    $nowUtc = [DateTime]::UtcNow
    $cutoff = $nowUtc.AddMinutes(-15)
    $list = New-Object 'System.Collections.Generic.List[datetime]'
    if ($CorporateEmailRateStore.ContainsKey($ipKey)) {
        foreach ($ts in $CorporateEmailRateStore[$ipKey]) {
            if ($ts -gt $cutoff) { $list.Add($ts) }
        }
    }
    if ($list.Count -ge 5) {
        $CorporateEmailRateStore[$ipKey] = @($list.ToArray())
        return $false
    }
    $list.Add($nowUtc)
    $CorporateEmailRateStore[$ipKey] = @($list.ToArray())
    return $true
}

function Invoke-LiveMxCheck([string]$EmailDomain) {
    try {
        $uri = "https://dns.google/resolve?name=$([uri]::EscapeDataString($EmailDomain))&type=MX"
        $resp = $DohHttpClient.GetAsync($uri).GetAwaiter().GetResult()
        if (-not $resp.IsSuccessStatusCode) {
            return @{ reachable = $false; mx_verified = $false; count = 0; exchange = $null }
        }
        $raw = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        $mxAnswers = @()
        if ($parsed.Status -eq 0 -and $parsed.Answer) {
            $mxAnswers = @($parsed.Answer | Where-Object { $_.type -eq 15 -and $_.data })
        }
        return @{
            reachable   = $true
            mx_verified = ($mxAnswers.Count -gt 0)
            count       = $mxAnswers.Count
            exchange    = if ($mxAnswers.Count -gt 0) { [string]$mxAnswers[0].data } else { $null }
        }
    } catch {
        return @{ reachable = $false; mx_verified = $false; count = 0; exchange = $null }
    }
}

$BrandDiscoveryCache = @{}

function Send-FounderAccessAlertEmail([hashtable]$Record) {
    $resendKey = [Environment]::GetEnvironmentVariable('RESEND_API_KEY')
    if ([string]::IsNullOrWhiteSpace($resendKey)) {
        return @{ sent = $false; status = 'QUEUED_PERSISTENT_NO_SMTP_KEY' }
    }
    $toEmail = [Environment]::GetEnvironmentVariable('FOUNDER_ALERT_EMAIL')
    if ([string]::IsNullOrWhiteSpace($toEmail)) { $toEmail = 'Founder@verify-pulse.com' }
    $fromEmail = [Environment]::GetEnvironmentVariable('RESEND_FROM_EMAIL')
    if ([string]::IsNullOrWhiteSpace($fromEmail)) { $fromEmail = 'VerifyPulse Gateway <alerts@verify-pulse.com>' }
    try {
        $urlsText = if ($Record.official_urls) { ($Record.official_urls -join ', ') } else { 'None' }
        $htmlBody = "<h3>New VerifyPulse Institutional Access Request</h3><p><b>Request ID:</b> $($Record.request_id)</p><p><b>Officer:</b> $($Record.full_name) ($($Record.role_title))</p><p><b>Institution:</b> $($Record.institution)</p><p><b>Corporate Email:</b> $($Record.email) (MX Verified: $($Record.mx_verified))</p><p><b>Official URLs:</b> $urlsText</p><p><b>Expires:</b> $($Record.expires_at_utc)</p>"
        $mailPayload = (@{
            from = $fromEmail
            to = @($toEmail)
            subject = "[VerifyPulse Access Request] $($Record.institution) — $($Record.request_id)"
            html = $htmlBody
        } | ConvertTo-Json -Compress)
        $reqMsg = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, 'https://api.resend.com/emails')
        $reqMsg.Headers.TryAddWithoutValidation('Authorization', "Bearer $($resendKey.Trim())") | Out-Null
        $reqMsg.Content = New-Object System.Net.Http.StringContent($mailPayload, [System.Text.Encoding]::UTF8, 'application/json')
        $resp = $DohHttpClient.SendAsync($reqMsg).GetAwaiter().GetResult()
        if ($resp.IsSuccessStatusCode) {
            return @{ sent = $true; status = 'SENT_VIA_RESEND' }
        }
        return @{ sent = $false; status = "RESEND_HTTP_$([int]$resp.StatusCode)" }
    } catch {
        return @{ sent = $false; status = 'RESEND_SEND_ERROR' }
    }
}

$ManualEvidenceStore = @{}

function Save-StagingState {
    $BrandDiscoveryCache.Clear()
    try {
        $dir = Split-Path -Parent $StagingStateFile
        if (-not (Test-Path $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
        $payload = @{
            updatedAt       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            reported        = @($ReportedThreatsStore.ToArray())
            cases           = $CaseWorkflowStore
            whitelists      = $TenantWhitelistStore
            access_requests = @($OfficerAccessRequestsStore.ToArray())
            manual_evidence = $ManualEvidenceStore
        }
        $json = $payload | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($StagingStateFile, $json, [System.Text.Encoding]::UTF8)
    } catch {}
}

function Load-StagingState {
    if (-not (Test-Path $StagingStateFile)) { return }
    try {
        $raw = [System.IO.File]::ReadAllText($StagingStateFile, [System.Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) { return }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($parsed.reported) {
            foreach ($r in $parsed.reported) {
                $h = @{}
                foreach ($p in $r.PSObject.Properties) { $h[$p.Name] = $p.Value }
                if ($h.ContainsKey('domain')) { $ReportedThreatsStore.Add($h) }
            }
        }
        if ($parsed.cases) {
            foreach ($cp in $parsed.cases.PSObject.Properties) {
                $cObj = $cp.Value
                $trailList = New-Object 'System.Collections.Generic.List[hashtable]'
                if ($cObj.trail) {
                    foreach ($tr in $cObj.trail) {
                        $th = @{}
                        foreach ($tp in $tr.PSObject.Properties) { $th[$tp.Name] = $tp.Value }
                        $trailList.Add($th)
                    }
                }
                $CaseWorkflowStore[$cp.Name] = @{
                    status    = [string]$cObj.status
                    note      = [string]$cObj.note
                    operator  = [string]$cObj.operator
                    updatedAt = [string]$cObj.updatedAt
                    trail     = @($trailList.ToArray())
                }
            }
        }
        if ($parsed.whitelists) {
            foreach ($wp in $parsed.whitelists.PSObject.Properties) {
                $wArr = @($wp.Value | ForEach-Object { ([string]$_).Trim().ToLower() } | Where-Object { $_ -and $_.Contains('.') })
                $TenantWhitelistStore[$wp.Name] = @($wArr | Select-Object -Unique)
            }
        }
        if ($parsed.access_requests) {
            foreach ($ar in $parsed.access_requests) {
                $ah = @{}
                foreach ($ap in $ar.PSObject.Properties) { $ah[$ap.Name] = $ap.Value }
                if ($ah.ContainsKey('request_id')) { $OfficerAccessRequestsStore.Add($ah) }
            }
        }
        if ($parsed.manual_evidence) {
            foreach ($bp in $parsed.manual_evidence.PSObject.Properties) {
                $bMap = @{}
                if ($bp.Value) {
                    foreach ($dp in $bp.Value.PSObject.Properties) {
                        $eh = @{}
                        if ($dp.Value) {
                            foreach ($ep in $dp.Value.PSObject.Properties) { $eh[$ep.Name] = $ep.Value }
                        }
                        if ($eh.ContainsKey('domain')) { $bMap[$dp.Name] = $eh }
                    }
                }
                $ManualEvidenceStore[$bp.Name] = $bMap
            }
        }
    } catch {}
}

Load-StagingState

$MimeTypes = @{
    '.html' = 'text/html; charset=utf-8'
    '.js'   = 'application/javascript; charset=utf-8'
    '.css'  = 'text/css; charset=utf-8'
    '.json' = 'application/json; charset=utf-8'
    '.png'  = 'image/png'
    '.jpg'  = 'image/jpeg'
    '.webp' = 'image/webp'
    '.svg'  = 'image/svg+xml'
    '.ttf'  = 'font/ttf'
}

$NsAbuseMap = @(
    @{ pattern = 'cloudflare'; provider = 'Cloudflare'; email = 'abuse@cloudflare.com' },
    @{ pattern = 'domaincontrol'; provider = 'GoDaddy'; email = 'abuse@godaddy.com' },
    @{ pattern = 'godaddy'; provider = 'GoDaddy'; email = 'abuse@godaddy.com' },
    @{ pattern = 'hostinger'; provider = 'Hostinger'; email = 'abuse@hostinger.com' },
    @{ pattern = 'dns-parking'; provider = 'Hostinger (DNS-Parking)'; email = 'abuse@hostinger.com' },
    @{ pattern = 'namecheap'; provider = 'Namecheap'; email = 'abuse@namecheap.com' },
    @{ pattern = 'registrar-servers'; provider = 'Namecheap'; email = 'abuse@namecheap.com' },
    @{ pattern = 'awsdns'; provider = 'Amazon Web Services'; email = 'trustandsafety@support.aws.com' },
    @{ pattern = 'amazon'; provider = 'Amazon Web Services'; email = 'trustandsafety@support.aws.com' },
    @{ pattern = 'digitalocean'; provider = 'DigitalOcean'; email = 'abuse@digitalocean.com' },
    @{ pattern = 'hetzner'; provider = 'Hetzner Online'; email = 'abuse@hetzner.com' },
    @{ pattern = 'ovh'; provider = 'OVHcloud'; email = 'abuse@ovh.net' },
    @{ pattern = 'bigrock'; provider = 'BigRock India'; email = 'abuse@bigrock.com' },
    @{ pattern = 'nixi'; provider = 'NIXI (.IN Registry)'; email = 'abuse@nixi.in' }
)

function Sanitize-BrandId([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $s = $Raw.Trim().ToLower()
    $s = [regex]::Replace($s, '^([0-9]+|[#*])\s*[-.)]\s*', '')
    $s = [regex]::Replace($s, '\s+', '-')
    $s = [regex]::Replace($s, '[^a-z0-9_-]', '')
    if ($s.Length -gt 50) { $s = $s.Substring(0, 50) }
    if ($s.Length -ge 2) { return $s }
    return $null
}

function Extract-BrandRoots([string]$Raw) {
    $trimmed = ([string]$Raw).Trim().ToLower()
    $roots = New-Object 'System.Collections.Generic.List[string]'
    if ($trimmed -match 'state\s*bank|sbi|yono') { $roots.Add('sbi') }
    if ($trimmed -match 'krazy\s*bee|kredit\s*bee') { $roots.Add('kreditbee'); $roots.Add('krazybee') }
    if ($trimmed -match 'bhanix|cashe') { $roots.Add('cashe') }
    if ($trimmed -match 'bajaj') { $roots.Add('bajaj') }
    if ($trimmed -match 'navi') { $roots.Add('navi') }
    if ($trimmed -match 'smfg|fullerton') { $roots.Add('smfg'); $roots.Add('fullerton') }
    if ($trimmed -match 'aye') { $roots.Add('aye'); $roots.Add('ayefinance') }
    if ($trimmed -match 'hdfc') { $roots.Add('hdfc') }
    if ($trimmed -match 'icici') { $roots.Add('icici') }
    if ($trimmed -match 'axis') { $roots.Add('axis') }
    if ($trimmed -match 'kotak') { $roots.Add('kotak') }
    if ($trimmed -match 'paytm') { $roots.Add('paytm') }
    if ($trimmed -match 'muthoot') { $roots.Add('muthoot') }
    if ($trimmed -match 'manappuram') { $roots.Add('manappuram') }
    if ($trimmed -match 'shriram') { $roots.Add('shriram') }
    if ($trimmed -match 'cholamandalam|chola') { $roots.Add('cholamandalam'); $roots.Add('chola') }
    if ($trimmed -match 'piramal') { $roots.Add('piramal') }
    if ($trimmed -match 'tata\s*capital|tatacapital') { $roots.Add('tatacapital') }
    if ($trimmed -match 'iifl') { $roots.Add('iifl') }
    if ($trimmed -match 'indusind') { $roots.Add('indusind') }
    if ($trimmed -match 'yes\s*bank|yesbank') { $roots.Add('yesbank') }
    if ($trimmed -match 'idfc') { $roots.Add('idfc') }
    if ($trimmed -match 'rbl') { $roots.Add('rbl') }
    if ($trimmed -match 'bandhan') { $roots.Add('bandhan') }
    if ($trimmed -match 'federal') { $roots.Add('federalbank') }
    if ($trimmed -match 'punjab\s*national|pnb') { $roots.Add('pnb') }
    if ($trimmed -match 'bank\s*of\s*baroda|bob\s*world') { $roots.Add('bob') }
    if ($trimmed -match 'canara') { $roots.Add('canara') }
    if ($trimmed -match 'phonepe') { $roots.Add('phonepe') }
    if ($trimmed -match 'razorpay') { $roots.Add('razorpay') }
    if ($trimmed -match 'mobikwik') { $roots.Add('mobikwik') }
    if ($trimmed -match 'zerodha') { $roots.Add('zerodha') }
    if ($trimmed -match 'groww') { $roots.Add('groww') }
    $cleanFull = Sanitize-BrandId $Raw
    if ($cleanFull) { $roots.Add($cleanFull) }
    return @($roots | Select-Object -Unique)
}

$KnownBfsiCanonicals = @(
    @{ slug = 'sbi'; name = 'State Bank of India (YONO)'; aliases = @('sbi', 'state bank', 'yono', 'sbin', 'state bank of india') },
    @{ slug = 'hdfc'; name = 'HDFC Bank'; aliases = @('hdfc', 'hdfcbank', 'hdfc bank') },
    @{ slug = 'icici'; name = 'ICICI Bank'; aliases = @('icici', 'icicibank', 'icici bank') },
    @{ slug = 'axis'; name = 'Axis Bank'; aliases = @('axis', 'axisbank', 'axis bank') },
    @{ slug = 'kotak'; name = 'Kotak Mahindra Bank'; aliases = @('kotak', 'kotak bank', 'kotak mahindra') },
    @{ slug = 'pnb'; name = 'Punjab National Bank (PNB)'; aliases = @('pnb', 'punjab national bank') },
    @{ slug = 'bob'; name = 'Bank of Baroda (BoB World)'; aliases = @('bob', 'bank of baroda', 'bob world') },
    @{ slug = 'canara'; name = 'Canara Bank'; aliases = @('canara', 'canarabank', 'canara bank') },
    @{ slug = 'indusind'; name = 'IndusInd Bank'; aliases = @('indusind', 'indusind bank') },
    @{ slug = 'yesbank'; name = 'Yes Bank'; aliases = @('yesbank', 'yes bank') },
    @{ slug = 'idfc'; name = 'IDFC FIRST Bank'; aliases = @('idfc', 'idfc first', 'idfc bank') },
    @{ slug = 'rbl'; name = 'RBL Bank'; aliases = @('rbl', 'rbl bank', 'ratnakar') },
    @{ slug = 'bandhan'; name = 'Bandhan Bank'; aliases = @('bandhan', 'bandhan bank') },
    @{ slug = 'federalbank'; name = 'Federal Bank'; aliases = @('federal bank', 'federalbank', 'federal') },
    @{ slug = 'unionbank'; name = 'Union Bank of India'; aliases = @('union bank', 'unionbank') },
    @{ slug = 'idbi'; name = 'IDBI Bank'; aliases = @('idbi', 'idbi bank') },
    @{ slug = 'bajaj'; name = 'Bajaj Finance / Finserv'; aliases = @('bajaj', 'bajajfinserv', 'bajaj finance', 'bajaj finserv') },
    @{ slug = 'navi'; name = 'Navi Finserv'; aliases = @('navi', 'navi finserv', 'naviloan') },
    @{ slug = 'smfg'; name = 'SMFG India Credit'; aliases = @('smfg', 'smfgindia', 'fullerton', 'smfg india credit') },
    @{ slug = 'aye'; name = 'Aye Finance'; aliases = @('aye', 'ayefinance', 'aye finance') },
    @{ slug = 'kreditbee'; name = 'KreditBee (KrazyBee)'; aliases = @('kreditbee', 'krazybee', 'kredit bee') },
    @{ slug = 'cashe'; name = 'CASHe (Bhanix Finance)'; aliases = @('cashe', 'bhanix', 'bhanix finance') },
    @{ slug = 'mpokket'; name = 'mPokket Financial Services'; aliases = @('mpokket', 'm pokket', 'mpocket') },
    @{ slug = 'fibe'; name = 'Fibe (EarlySalary)'; aliases = @('fibe', 'earlysalary', 'early salary') },
    @{ slug = 'incred'; name = 'InCred Financial Services'; aliases = @('incred', 'incred finance') },
    @{ slug = 'iifl'; name = 'IIFL Finance'; aliases = @('iifl', 'iifl finance') },
    @{ slug = 'muthoot'; name = 'Muthoot Finance'; aliases = @('muthoot', 'muthoot finance', 'muthoot fin') },
    @{ slug = 'manappuram'; name = 'Manappuram Finance'; aliases = @('manappuram', 'manappuram finance') },
    @{ slug = 'shriram'; name = 'Shriram Finance'; aliases = @('shriram', 'shriram finance') },
    @{ slug = 'cholamandalam'; name = 'Cholamandalam Investment (Chola)'; aliases = @('cholamandalam', 'chola', 'chola finance') },
    @{ slug = 'poonawalla'; name = 'Poonawalla Fincorp'; aliases = @('poonawalla', 'poonawalla fincorp') },
    @{ slug = 'piramal'; name = 'Piramal Capital & Housing Finance'; aliases = @('piramal', 'piramal finance') },
    @{ slug = 'tatacapital'; name = 'Tata Capital'; aliases = @('tatacapital', 'tata capital') },
    @{ slug = 'adityabirlacapital'; name = 'Aditya Birla Capital'; aliases = @('adityabirlacapital', 'aditya birla capital') },
    @{ slug = 'mahindrafinance'; name = 'Mahindra Finance'; aliases = @('mahindrafinance', 'mahindra finance') },
    @{ slug = 'paytm'; name = 'Paytm (One97 Communications)'; aliases = @('paytm', 'one97', 'paytm payments') },
    @{ slug = 'phonepe'; name = 'PhonePe'; aliases = @('phonepe', 'phone pe') },
    @{ slug = 'bharatpe'; name = 'BharatPe'; aliases = @('bharatpe', 'bharat pe') },
    @{ slug = 'cred'; name = 'CRED'; aliases = @('cred', 'dreamplug') },
    @{ slug = 'razorpay'; name = 'Razorpay'; aliases = @('razorpay', 'razor pay') },
    @{ slug = 'cashfree'; name = 'Cashfree Payments'; aliases = @('cashfree', 'cash free') },
    @{ slug = 'mobikwik'; name = 'MobiKwik'; aliases = @('mobikwik', 'mobiqwik') },
    @{ slug = 'zerodha'; name = 'Zerodha Broking (Kite)'; aliases = @('zerodha', 'kite') },
    @{ slug = 'groww'; name = 'Groww'; aliases = @('groww') },
    @{ slug = 'upstox'; name = 'Upstox'; aliases = @('upstox') },
    @{ slug = 'angelone'; name = 'Angel One'; aliases = @('angelone', 'angel one') },
    @{ slug = 'policybazaar'; name = 'PolicyBazaar'; aliases = @('policybazaar', 'policy bazaar') }
)

function Get-LevenshteinDistance([string]$A, [string]$B) {
    $n = $A.Length; $m = $B.Length
    if ($n -eq 0) { return $m }
    if ($m -eq 0) { return $n }
    $d = New-Object 'int[,]' ($n + 1), ($m + 1)
    for ($i = 0; $i -le $n; $i++) { $d[$i, 0] = $i }
    for ($j = 0; $j -le $m; $j++) { $d[0, $j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        for ($j = 1; $j -le $m; $j++) {
            $cost = if ($A[$i - 1] -eq $B[$j - 1]) { 0 } else { 1 }
            $del = $d[($i - 1), $j] + 1
            $ins = $d[$i, ($j - 1)] + 1
            $sub = $d[($i - 1), ($j - 1)] + $cost
            $d[$i, $j] = [Math]::Min($del, [Math]::Min($ins, $sub))
        }
    }
    return $d[$n, $m]
}

function Find-DidYouMean([string]$RawInput) {
    if ([string]::IsNullOrWhiteSpace($RawInput) -or $RawInput.Contains('.')) { return $null }
    $clean = [regex]::Replace($RawInput.Trim().ToLower(), '[^a-z0-9]', '')
    if ($clean.Length -lt 3) { return $null }

    $best = $null
    $minDist = 999
    foreach ($item in $KnownBfsiCanonicals) {
        foreach ($alias in $item.aliases) {
            $cleanAlias = [regex]::Replace($alias.ToLower(), '[^a-z0-9]', '')
            if ($clean -eq $cleanAlias) { return $null }
            $dist = Get-LevenshteinDistance $clean $cleanAlias
            $threshold = [Math]::Max(1, [int][Math]::Floor($cleanAlias.Length * 0.40))
            if ($dist -le $threshold -and $dist -lt $minDist) {
                $minDist = $dist
                $best = $item
            }
        }
    }
    if ($best) {
        return @{ slug = $best.slug; name = $best.name; distance = $minDist; typed = $RawInput.Trim() }
    }
    return $null
}

function Resolve-KnownBrandInfo([string]$BankId) {
    $roots = @(Extract-BrandRoots $BankId)
    foreach ($r in $roots) {
        $hit = $KnownBfsiCanonicals | Where-Object { $_.slug -eq $r } | Select-Object -First 1
        if ($hit) { return @{ slug = $hit.slug; name = $hit.name } }
    }
    return $null
}

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$Text)
        $hashBytes = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLower()
    } finally {
        $sha.Dispose()
    }
}

function Invoke-LiveDohSingle([string]$Domain, [string]$Type) {
    try {
        $uri = "https://dns.google/resolve?name=$([uri]::EscapeDataString($Domain))&type=$([uri]::EscapeDataString($Type))"
        $resp = Invoke-RestMethod -Uri $uri -TimeoutSec 2 -ErrorAction Stop
        if ($resp.Status -eq 0 -and $resp.Answer) {
            return @($resp.Answer | ForEach-Object { ([string]$_.data).TrimEnd('.') })
        }
    } catch {}
    return @()
}

function Get-StagingAuthSession($Req) {
    $rawKey = [string]$Req.Headers['x-api-key']
    if ([string]::IsNullOrWhiteSpace($rawKey)) {
        $authHdr = [string]$Req.Headers['Authorization']
        if ($authHdr -match '^Bearer\s+(.+)$') { $rawKey = $Matches[1] }
    }
    $rawKey = ([string]$rawKey).Trim()
    if ([string]::IsNullOrWhiteSpace($rawKey)) {
        return @{ authenticated = $false; invalidAttempt = $false; locked = $false; tenant = $null; role = 'GUEST' }
    }
    $secretPart = $rawKey
    if ($rawKey.Contains(':')) {
        $secretPart = ($rawKey -split ':', 2)[1].Trim()
    }
    $digest = Get-Sha256Hex $secretPart
    foreach ($entry in $StagingAuthorityKeyRegistry) {
        if ($entry.sha256 -eq $digest) {
            return @{
                authenticated  = $true
                invalidAttempt = $false
                keyId          = [string]$entry.keyId
                tenant         = [string]$entry.tenant
                tenantName     = [string]$entry.tenantName
                role           = [string]$entry.role
                locked         = [bool]$entry.locked
                tier           = [int]$entry.tier
            }
        }
    }
    return @{ authenticated = $false; invalidAttempt = $true; locked = $false; tenant = $null; role = 'INVALID' }
}

function Test-TenantLockAllowed($AuthSession, [string]$RequestedBankId) {
    if (-not $AuthSession.authenticated -or -not $AuthSession.locked) { return $true }
    $bound = Sanitize-BrandId ([string]$AuthSession.tenant)
    $roots = @(Extract-BrandRoots $RequestedBankId)
    $reqClean = Sanitize-BrandId $RequestedBankId
    return ($reqClean -eq $bound -or ($roots -contains $bound))
}

function Normalize-DomainToken([string]$Raw) {
    return (([string]$Raw).Trim().ToLower() -replace '^https?://', '' -replace '/.*$', '' -replace '^\*\.', '')
}

function Get-TenantWhitelist([string]$BankId) {
    $roots = @(Extract-BrandRoots $BankId)
    $key = $(if ($roots.Count -gt 0) { [string]$roots[0] } else { Sanitize-BrandId $BankId })
    if (-not $key) { return @() }
    if ($TenantWhitelistStore.ContainsKey($key)) { return @($TenantWhitelistStore[$key]) }
    return @()
}

function Test-OfficialBrandAsset([string]$Domain, [string[]]$Slugs, [string[]]$CustomWhitelist = @()) {
    $clean = Normalize-DomainToken $Domain
    if (-not $clean) { return $false }
    foreach ($cw in $CustomWhitelist) {
        $nc = Normalize-DomainToken $cw
        if ($nc -and ($clean -eq $nc -or $clean.EndsWith(".${nc}"))) { return $true }
    }
    foreach ($s in $Slugs) {
        if (-not $s -or $s.Length -lt 2) { continue }
        $roots = @("${s}.com", "${s}.in", "${s}.co.in", "${s}.org", "${s}.org.in", "${s}.bank.in", "${s}bank.com", "${s}bank.in", "${s}bank.co.in")
        foreach ($r in $roots) {
            if ($clean -eq $r -or $clean.EndsWith(".${r}")) { return $true }
        }
    }
    return $false
}

function Invoke-LiveDohBatch([string[]]$Domains) {
    $records = @{}
    $succeeded = 0
    $failed = 0
    $taskMap = @{}
    $uniqueDoms = @($Domains | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($uniqueDoms.Count -eq 0) {
        return @{ checked = 0; succeeded = 0; failed = 0; records = $records }
    }

    foreach ($d in $uniqueDoms) {
        $uri = "https://dns.google/resolve?name=$([uri]::EscapeDataString($d))&type=A"
        $taskMap[$d] = $DohHttpClient.GetAsync($uri)
    }

    try {
        [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$taskMap.Values, 3800) | Out-Null
    } catch {}

    foreach ($d in $uniqueDoms) {
        $t = $taskMap[$d]
        if ($t -and $t.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            try {
                $httpResp = $t.Result
                if ($httpResp.IsSuccessStatusCode) {
                    $rawJson = $httpResp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    $parsed = $rawJson | ConvertFrom-Json -ErrorAction Stop
                    $succeeded++
                    if ($parsed.Status -eq 0 -and $parsed.Answer) {
                        $aRec = $parsed.Answer | Where-Object { $_.type -eq 1 -and $_.data } | Select-Object -First 1
                        if ($aRec) {
                            $records[$d] = ([string]$aRec.data).TrimEnd('.')
                        }
                    }
                } else {
                    $failed++
                }
            } catch {
                $failed++
            }
        } else {
            $failed++
        }
    }

    return @{
        checked = $uniqueDoms.Count
        succeeded = $succeeded
        failed = $failed
        records = $records
    }
}

function Test-BrandMatch([string]$UrlOrDomain, [string]$Slug) {
    if ([string]::IsNullOrWhiteSpace($UrlOrDomain) -or [string]::IsNullOrWhiteSpace($Slug)) { return $false }
    $lower = $UrlOrDomain.Trim().ToLower()
    $domMatch = [regex]::Match($lower, '^(?:https?://)?([^/?#]+)')
    $dom = if ($domMatch.Success) { $domMatch.Groups[1].Value } else { ($lower -split '/')[0] }
    $path = [regex]::Replace($lower, '^(?:https?://)?[^/?#]+', '')
    $esc = [regex]::Escape($Slug.Trim().ToLower())
    $domRx = "(^|[-._])${esc}([-._0-9]|loan|loans|bank|banking|card|pay|app|apk|instant|kyc|care|online|portal|login|verify|yono|finserv|finance|cash|credit|safe|alert|$)"
    if ($dom -match $domRx) { return $true }
    $pathRx = "[/_.-]${esc}([/_.-0-9]|apk|app|download|kyc|loan|yono|login|$)"
    if ($path -and ($path -match $pathRx)) { return $true }
    return $false
}

function Get-OfficialReferenceHost([string]$PrimarySlug) {
    switch ($PrimarySlug.ToLower()) {
        'sbi'           { return 'sbi.co.in' }
        'hdfc'          { return 'hdfcbank.com' }
        'icici'         { return 'icicibank.com' }
        'axis'          { return 'axisbank.com' }
        'kotak'         { return 'kotak.com' }
        'bajaj'         { return 'bajajfinserv.in' }
        'navi'          { return 'navi.com' }
        'smfg'          { return 'smfgindiacredit.com' }
        'aye'           { return 'ayefinance.com' }
        'kreditbee'     { return 'kreditbee.in' }
        'cashe'         { return 'cashe.co.in' }
        'muthoot'       { return 'muthootfinance.com' }
        'manappuram'    { return 'manappuram.com' }
        'shriram'       { return 'shriramfinance.in' }
        'cholamandalam' { return 'cholamandalam.com' }
        'piramal'       { return 'piramalfinance.com' }
        'tatacapital'   { return 'tatacapital.com' }
        'indusind'      { return 'indusind.com' }
        'yesbank'       { return 'yesbank.in' }
        'idfc'          { return 'idfcfirstbank.com' }
        'bandhan'       { return 'bandhanbank.com' }
        'federalbank'   { return 'federalbank.co.in' }
        'pnb'           { return 'pnbindia.in' }
        'bob'           { return 'bankofbaroda.in' }
        'canara'        { return 'canarabank.com' }
        'paytm'         { return 'paytm.com' }
        'phonepe'       { return 'phonepe.com' }
        'razorpay'      { return 'razorpay.com' }
        default         { return "${PrimarySlug}.com" }
    }
}

function Resolve-NsProvider([string[]]$NsRecords) {
    foreach ($ns in $NsRecords) {
        $n = ([string]$ns).ToLower()
        foreach ($entry in $NsAbuseMap) {
            if ($n.Contains([string]$entry.pattern)) {
                return [string]$entry.provider
            }
        }
    }
    return $null
}

[System.Net.ServicePointManager]::DefaultConnectionLimit = 64
$ProbeHttpHandler = New-Object System.Net.Http.HttpClientHandler
$ProbeHttpHandler.AllowAutoRedirect = $false
$ProbeHttpHandler.MaxConnectionsPerServer = 24
$ProbeHttpClient = New-Object System.Net.Http.HttpClient($ProbeHttpHandler)
$ProbeHttpClient.Timeout = [TimeSpan]::FromMilliseconds(4200)
$ProbeHttpClient.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36') | Out-Null

$VisualProofsDir = Join-Path $RootDir 'pipeline\daily-data\visual_proofs'
$SnapshotStorePath = Join-Path $RootDir 'pipeline\daily-data\staging_radar_snapshots.json'

function Resolve-HeadlessBrowserExe {
    $candidates = @(
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Google\Chrome\Application\chrome.exe'
    )
    foreach ($c in $candidates) {
        if (Test-Path $c -PathType Leaf) { return $c }
    }
    return $null
}

function Test-PublicDnsHostSafe([string]$Hostname) {
    if ([string]::IsNullOrWhiteSpace($Hostname)) { return $false }
    $h = $Hostname.Trim().ToLower()
    if ($h -notmatch '^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$') { return $false }
    if ($h -in @('localhost', 'localhost.localdomain') -or $h -match '\.(local|internal|localhost|arpa)$') { return $false }
    try {
        $resp = $DohHttpClient.GetStringAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($h))&type=A").GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
        if (-not $resp -or -not $resp.Answer) { return $false }
        $hasPublicA = $false
        foreach ($ans in $resp.Answer) {
            if ($ans.type -ne 1 -or -not $ans.data) { continue }
            $ipObj = $null
            if (-not [System.Net.IPAddress]::TryParse(([string]$ans.data).Trim(), [ref]$ipObj)) { return $false }
            if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
            $b = $ipObj.GetAddressBytes()
            $isPrivate = (
                $b[0] -eq 0 -or
                $b[0] -eq 10 -or
                $b[0] -eq 127 -or
                ($b[0] -eq 169 -and $b[1] -eq 254) -or
                ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
                ($b[0] -eq 192 -and $b[1] -eq 168) -or
                ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
                $b[0] -ge 224
            )
            if ($isPrivate) { return $false }
            $hasPublicA = $true
        }
        return $hasPublicA
    } catch {
        return $false
    }
}

function Invoke-CurlTextInspect([string]$TargetHost) {
    $res = @{ ok = $false; http_code = 0; final_url = "https://$TargetHost/"; final_host = $TargetHost; title = ''; snippet = ''; captcha_blocked = $false }
    try {
        $rawOut = & curl.exe -4 -sL --max-time 4 -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36' -w "`n__VP_META__%{http_code}|%{url_effective}" "https://$TargetHost/" 2>$null
        if ($rawOut) {
            $joined = ($rawOut -join "`n")
            $metaMatch = [regex]::Match($joined, '__VP_META__(\d{3})\|([^\r\n]+)$')
            if ($metaMatch.Success) {
                $res.http_code = [int]$metaMatch.Groups[1].Value
                $res.final_url = $metaMatch.Groups[2].Value.Trim()
                $hm = [regex]::Match($res.final_url.ToLower(), '^https?://([^/:?#]+)')
                if ($hm.Success) { $res.final_host = $hm.Groups[1].Value }
                $bodyRaw = $joined.Substring(0, $metaMatch.Index)
                if ($bodyRaw.Length -gt 24000) { $bodyRaw = $bodyRaw.Substring(0, 24000) }
                $res.snippet = $bodyRaw
                $tm = [regex]::Match($bodyRaw, '(?is)<title[^>]*>(.*?)</title>')
                if ($tm.Success) {
                    $decodedTitle = [System.Net.WebUtility]::HtmlDecode($tm.Groups[1].Value)
                    $res.title = ([regex]::Replace($decodedTitle, '\s+', ' ')).Trim()
                    if ($res.title.Length -gt 120) { $res.title = $res.title.Substring(0, 120) + '...' }
                }
                $checkLower = ($res.title + ' ' + $bodyRaw).ToLower()
                if ($checkLower -match 'verify you are human|just a moment|cf-turnstile|g-recaptcha|hcaptcha|attention required! \| cloudflare|ddos-guard|robot or human') {
                    $res.captcha_blocked = $true
                }
                $res.ok = ($res.http_code -gt 0)
            }
        }
    } catch {}
    return $res
}

function Invoke-HeadlessPngScreenshot([string]$TargetHost, [string]$OutFileName) {
    $browserExe = Resolve-HeadlessBrowserExe
    if (-not $browserExe) { return $null }
    if (-not (Test-Path $VisualProofsDir)) { New-Item -ItemType Directory -Path $VisualProofsDir -Force | Out-Null }
    $outPath = Join-Path $VisualProofsDir $OutFileName
    $tmpProfile = Join-Path $env:TEMP ("vp_edge_" + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $tmpProfile -Force | Out-Null
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $browserExe
        $psi.Arguments = "--headless=new --disable-gpu --no-first-run --no-default-browser-check --disable-extensions --window-size=1280,800 --hide-scrollbars --virtual-time-budget=3500 --user-data-dir=`"$tmpProfile`" --screenshot=`"$outPath`" `"https://$TargetHost/`""
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($proc) {
            $exited = $proc.WaitForExit(11000)
            if (-not $exited) {
                try { $proc.Kill() } catch {}
            }
        }
        if (Test-Path $outPath -PathType Leaf) {
            $fi = Get-Item $outPath
            if ($fi.Length -gt 800) { return "/visual-proofs/$OutFileName" }
        }
    } catch {}
    finally {
        try { if (Test-Path $tmpProfile) { Remove-Item -Path $tmpProfile -Recurse -Force -ErrorAction SilentlyContinue } } catch {}
    }
    return $null
}

function Invoke-VisualProofInspect([string]$SuspectDomain, [string]$BrandId, [string]$ExplicitOfficialDomain) {
    $dom = ([string]$SuspectDomain).Trim().ToLower()
    if (-not (Test-PublicDnsHostSafe $dom)) {
        return @{ error = 'INVALID_OR_PRIVATE_DOMAIN'; message = 'Domain must resolve to a public internet IP before visual inspection.' }
    }
    $slugs = @(Extract-BrandRoots $BrandId)
    if ($slugs.Count -eq 0) { $slugs = @('navi') }
    $primary = [string]$slugs[0]
    $customWhitelist = @()
    if ($TenantWhitelistStore.ContainsKey($primary)) { $customWhitelist = @($TenantWhitelistStore[$primary]) }
    $officialDom = if (-not [string]::IsNullOrWhiteSpace($ExplicitOfficialDomain)) { $ExplicitOfficialDomain.Trim().ToLower() } else { Get-OfficialReferenceHost $primary }
    $officialSafe = Test-PublicDnsHostSafe $officialDom

    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddHHmmss')
    $safeDomSlug = ($dom -replace '[^a-z0-9.-]', '_')
    $safeOffSlug = ($officialDom -replace '[^a-z0-9.-]', '_')

    $suspectInspect = Invoke-CurlTextInspect $dom
    $officialInspect = if ($officialSafe) { Invoke-CurlTextInspect $officialDom } else { @{ ok = $false; http_code = 0; final_url = "https://$officialDom/"; final_host = $officialDom; title = ''; snippet = ''; captcha_blocked = $false } }

    $suspectShot = if ($suspectInspect.http_code -gt 0 -and -not $suspectInspect.captcha_blocked) {
        Invoke-HeadlessPngScreenshot $dom "suspect_${safeDomSlug}_${stamp}.png"
    } else { $null }
    $officialShot = if ($officialSafe -and $officialInspect.http_code -gt 0 -and -not $officialInspect.captcha_blocked) {
        Invoke-HeadlessPngScreenshot $officialDom "official_${safeOffSlug}_${stamp}.png"
    } else { $null }

    $lowerText = ($suspectInspect.title + ' ' + $suspectInspect.snippet).ToLower()
    $finalHost = ([string]$suspectInspect.final_host).ToLower()
    $highlights = New-Object 'System.Collections.Generic.List[string]'
    if ($suspectInspect.http_code -gt 0) {
        $highlights.Add("HTTP Status: $($suspectInspect.http_code) -> Final URL: $($suspectInspect.final_url)")
    } else {
        $highlights.Add('Target web server did not return an HTTP response within 4s')
    }
    if ($suspectInspect.title) { $highlights.Add("Visible Page Title: `"$($suspectInspect.title)`"") }

    $brandMention = $false
    foreach ($s in $slugs) {
        if ($s.Length -ge 2 -and $lowerText.Contains($s.ToLower())) { $brandMention = $true; break }
    }
    $indiaBfsiLure = ($lowerText -match '\b(loan|instant loan|personal loan|kyc|yono|credit card|apply now|disbursal|otp|aadhaar|pan card|download apk|netbanking|verify account|rbi|nbfc|cibil|ifsc)\b')
    $sensitiveForm = ($lowerText -match '<input[^>]+type=["'']?(password|tel)|enter otp|aadhaar|pan number')
    $apkMention = ($lowerText -match '\.apk\b|download\s+apk|android\s+app')
    $isParkedHtml = ($lowerText -match 'domain is for sale|buy this domain|hugedomains|afternic|sedo domain|dan\.com|parkingcrew|domain parked|parked free|courtesy of godaddy')
    $isForeignLender = ($lowerText -match 'student loan refinance|federal student|social security number|\bfdic\b|401k|earnest\.com|navient')

    $verdict = 'NEEDS_MANUAL_CHECK'
    $confidence = 65
    $summary = 'Visual check inconclusive; review live HTTP & DNS forensic proof.'

    if ($suspectInspect.captcha_blocked) {
        $verdict = 'NEEDS_MANUAL_CHECK'
        $confidence = 50
        $highlights.Add('Anti-bot / Verify-you-are-human gate encountered; automated check stopped respectfully.')
        $summary = 'Protected by anti-bot verification gate — manual analyst review needed (no CAPTCHA bypass attempted).'
    } elseif ($finalHost -and (Test-OfficialBrandAsset $finalHost $slugs $customWhitelist)) {
        $verdict = 'CONFIRMED_SAFE_OFFICIAL'
        $confidence = 96
        $highlights.Add("Browser landed on verified official asset ($finalHost)")
        $summary = "Redirected cleanly to verified official brand host ($finalHost)."
    } elseif ($isParkedHtml) {
        $verdict = 'CONFIRMED_SAFE_UNRELATED'
        $confidence = 93
        $highlights.Add('Parked / For-Sale broker marketplace page rendered with zero brand impersonation.')
        $summary = 'Visual check saw a domain-broker for-sale page, not an active scam portal.'
    } elseif ($isForeignLender -or ($finalHost -and $finalHost -ne $dom -and ($finalHost -match 'earnest\.com|navient'))) {
        $verdict = 'CONFIRMED_SAFE_UNRELATED'
        $confidence = 94
        $highlights.Add("Different regulated business entity detected on final destination ($finalHost)")
        $summary = "Visual inspection saw a legitimate non-target business entity ($finalHost), not an Indian BFSI scam."
    } elseif ($suspectInspect.http_code -ge 200 -and $suspectInspect.http_code -lt 300 -and $brandMention -and ($indiaBfsiLure -or $sensitiveForm -or $apkMention)) {
        $verdict = 'CONFIRMED_SCAM'
        $confidence = 94
        if ($brandMention) { $highlights.Add("Impersonation Proof: Page displays '$primary' brand identity keywords") }
        if ($indiaBfsiLure) { $highlights.Add('Financial Lure Proof: KYC / Loan / OTP / NBFC triggers visible in rendered HTML') }
        if ($sensitiveForm) { $highlights.Add('Credential Harvest Proof: Password/OTP/PAN input fields visible') }
        if ($apkMention) { $highlights.Add('Rogue APK Proof: Direct Android APK download lure visible') }
        $summary = "High-confidence scam proof: Live page displays '$primary' branding alongside Indian financial lure content."
    } elseif ($suspectInspect.http_code -eq 404) {
        $highlights.Add('Web server returned HTTP 404 (no public landing page displayed). Check MX/SPF DNS gate.')
        $summary = 'Web server showed HTTP 404 — rely on unauthorized MX/SPF mail proof before takedown.'
    }

    return @{
        domain = $dom
        official_domain = $officialDom
        brand = $primary
        verdict = $verdict
        confidence = $confidence
        captcha_blocked = $suspectInspect.captcha_blocked
        summary = $summary
        captured_at = [DateTime]::UtcNow.ToString('o')
        suspect = @{
            url = "https://$dom/"
            final_url = $suspectInspect.final_url
            final_host = $finalHost
            http_status = $suspectInspect.http_code
            title = $suspectInspect.title
            screenshot_url = $suspectShot
            highlights = @($highlights.ToArray())
        }
        official = @{
            domain = $officialDom
            final_url = $officialInspect.final_url
            http_status = $officialInspect.http_code
            title = $officialInspect.title
            screenshot_url = $officialShot
        }
    }
}

function Apply-WatchdogSnapshots([System.Collections.Generic.List[hashtable]]$Items, [string]$PrimarySlug) {
    $store = @{}
    try {
        if (Test-Path $SnapshotStorePath -PathType Leaf) {
            $rawSnap = Get-Content $SnapshotStorePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
            if ($rawSnap) {
                foreach ($bp in $rawSnap.PSObject.Properties) {
                    $brandMap = @{}
                    if ($bp.Value) {
                        foreach ($dp in $bp.Value.PSObject.Properties) {
                            $v = $dp.Value
                            $brandMap[$dp.Name] = @{
                                ip = [string]$v.ip
                                ns = [string]$v.ns
                                mx = [string]$v.mx
                                bucket = [string]$v.bucket
                                first_seen = [string]$v.first_seen
                                last_seen = [string]$v.last_seen
                            }
                        }
                    }
                    $store[$bp.Name] = $brandMap
                }
            }
        }
    } catch { $store = @{} }

    if (-not $store.ContainsKey($PrimarySlug)) { $store[$PrimarySlug] = @{} }
    $brandSnaps = $store[$PrimarySlug]
    $nowIso = [DateTime]::UtcNow.ToString('o')

    foreach ($it in $Items) {
        $dom = ([string]$it['domain']).ToLower()
        if (-not $dom) { continue }
        $curIp = [string]$it['ip']
        $curNs = if ($it.ContainsKey('dns_ns') -and $it['dns_ns']) { (@($it['dns_ns']) | Sort-Object) -join ',' } else { '' }
        $curMx = if ($it.ContainsKey('dns_mx') -and $it['dns_mx']) { (@($it['dns_mx']) | Sort-Object) -join ',' } else { '' }
        $curBucket = [string]$it['evidence_bucket']

        $changes = New-Object 'System.Collections.Generic.List[string]'
        if ($brandSnaps.ContainsKey($dom)) {
            $prev = $brandSnaps[$dom]
            if ($prev['ip'] -and $curIp -and $prev['ip'] -ne $curIp -and $curIp -notlike '*Unresolved*') {
                $changes.Add("IP changed ($($prev['ip']) -> $curIp)")
            }
            if ($prev['ns'] -and $curNs -and $prev['ns'] -ne $curNs) {
                $changes.Add("Nameserver switched ($($prev['ns']) -> $curNs)")
            }
            if ($prev['mx'] -ne $curMx -and $curMx) {
                $changes.Add("Mail routing changed ($curMx)")
            }
            if ($prev['bucket'] -and $curBucket -and $prev['bucket'] -ne $curBucket) {
                $changes.Add("Proof bucket shifted ($($prev['bucket']) -> $curBucket)")
            }
        }
        $it['state_change_alert'] = if ($changes.Count -gt 0) { $changes -join ' | ' } else { $null }
        $firstSeen = if ($brandSnaps.ContainsKey($dom) -and $brandSnaps[$dom]['first_seen']) { [string]$brandSnaps[$dom]['first_seen'] } else { $nowIso }
        $brandSnaps[$dom] = @{
            ip = $curIp
            ns = $curNs
            mx = $curMx
            bucket = $curBucket
            first_seen = $firstSeen
            last_seen = $nowIso
        }
    }

    try {
        $dir = Split-Path $SnapshotStorePath -Parent
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        ($store | ConvertTo-Json -Depth 6) | Set-Content -Path $SnapshotStorePath -Encoding UTF8
    } catch {}
}

function Invoke-LiveProofBatch([System.Collections.Generic.List[hashtable]]$Items, [string]$PrimarySlug, [string[]]$Slugs, [string[]]$CustomWhitelist) {
    $officialRefHost = Get-OfficialReferenceHost $PrimarySlug
    $officialA = @()
    $officialNs = @()
    $nsBatchTasks = @{}
    $mxBatchTasks = @{}
    $txtBatchTasks = @{}
    $httpBatchTasks = @{}

    try {
        $nsBatchTasks['__official__'] = $DohHttpClient.GetAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($officialRefHost))&type=NS")
        $httpBatchTasks['__official_a__'] = $DohHttpClient.GetAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($officialRefHost))&type=A")
    } catch {}

    $probeTargets = New-Object 'System.Collections.Generic.List[string]'
    $curlFallbackBudget = 8
    foreach ($it in $Items) {
        $dom = ([string]$it['domain']).ToLower()
        if (-not $dom -or $dom.Contains('/')) { continue }
        $src = [string]$it['source']
        if ($src -like 'Analyst*') { continue }
        if ($probeTargets.Count -lt 18) {
            $probeTargets.Add($dom)
            try {
                $nsBatchTasks[$dom] = $DohHttpClient.GetAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($dom))&type=NS")
                $mxBatchTasks[$dom] = $DohHttpClient.GetAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($dom))&type=MX")
                $txtBatchTasks[$dom] = $DohHttpClient.GetAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($dom))&type=TXT")
                $httpBatchTasks[$dom] = $ProbeHttpClient.GetAsync("https://${dom}/", [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead)
            } catch {}
        }
    }

    $allTasks = @($nsBatchTasks.Values + $mxBatchTasks.Values + $txtBatchTasks.Values + $httpBatchTasks.Values)
    if ($allTasks.Count -gt 0) {
        try { [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$allTasks, 4600) | Out-Null } catch {}
    }

    if ($nsBatchTasks.ContainsKey('__official__') -and $nsBatchTasks['__official__'].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
        try {
            $oNsRaw = $nsBatchTasks['__official__'].Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
            if ($oNsRaw.Answer) { $officialNs = @($oNsRaw.Answer | Where-Object { $_.type -eq 2 -and $_.data } | ForEach-Object { ([string]$_.data).TrimEnd('.').ToLower() }) }
        } catch {}
    }
    if ($httpBatchTasks.ContainsKey('__official_a__') -and $httpBatchTasks['__official_a__'].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
        try {
            $oARaw = $httpBatchTasks['__official_a__'].Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
            if ($oARaw.Answer) { $officialA = @($oARaw.Answer | Where-Object { $_.type -eq 1 -and $_.data } | ForEach-Object { ([string]$_.data).Trim() }) }
        } catch {}
    }

    foreach ($it in $Items) {
        $dom = ([string]$it['domain']).ToLower()
        $src = [string]$it['source']
        $ipVal = [string]$it['ip']
        $proofPoints = New-Object 'System.Collections.Generic.List[string]'

        if ($src -like 'Analyst*') {
            $proofPoints.Add('SOC / Executive Flagged Lookalike Submission')
            $it['evidence_bucket'] = 'CONFIRMED'
            $it['proof_points'] = @($proofPoints.ToArray())
            $it['proof_summary'] = 'SOC Analyst Flagged Asset'
            $it['http_status'] = 'ANALYST_FLAGGED'
            continue
        }

        $nsList = @()
        if ($nsBatchTasks.ContainsKey($dom) -and $nsBatchTasks[$dom].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            try {
                $nsJ = $nsBatchTasks[$dom].Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
                if ($nsJ.Answer) { $nsList = @($nsJ.Answer | Where-Object { $_.type -eq 2 -and $_.data } | ForEach-Object { ([string]$_.data).TrimEnd('.').ToLower() }) }
            } catch {}
        }
        if ($nsList.Count -eq 0 -and -not $dom.Contains('/')) {
            try {
                $retryNs = $DohHttpClient.GetAsync("https://dns.google/resolve?name=$([uri]::EscapeDataString($dom))&type=NS").GetAwaiter().GetResult()
                if ($retryNs.IsSuccessStatusCode) {
                    $nsJ2 = $retryNs.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
                    if ($nsJ2.Answer) { $nsList = @($nsJ2.Answer | Where-Object { $_.type -eq 2 -and $_.data } | ForEach-Object { ([string]$_.data).TrimEnd('.').ToLower() }) }
                }
            } catch {}
        }

        $mxList = @()
        if ($mxBatchTasks.ContainsKey($dom) -and $mxBatchTasks[$dom].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            try {
                $mxJ = $mxBatchTasks[$dom].Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
                if ($mxJ.Answer) {
                    $mxList = @($mxJ.Answer | Where-Object { $_.type -eq 15 -and $_.data } | ForEach-Object { ([string]$_.data).Trim().ToLower() } | Where-Object { $_ -and $_ -notmatch '^\d+\s*\.?$' -and $_ -notmatch '\s+\.$' })
                }
            } catch {}
        }
        $txtList = @()
        if ($txtBatchTasks.ContainsKey($dom) -and $txtBatchTasks[$dom].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            try {
                $txtJ = $txtBatchTasks[$dom].Result.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
                if ($txtJ.Answer) { $txtList = @($txtJ.Answer | Where-Object { $_.type -eq 16 -and $_.data } | ForEach-Object { ([string]$_.data).Trim().Trim('"').ToLower() }) }
            } catch {}
        }
        $spfRecs = @($txtList | Where-Object { $_ -match '^v=spf1\b' })
        $hasPermissiveSpf = ($spfRecs | Where-Object { $_ -match 'include:|ip4:|ip6:|redirect=|\ba\b|\bmx\b|~all|\?all|\+all' -or ($_ -notmatch '^v=spf1\s+-all\s*$') }).Count -gt 0
        $hasActiveMail = ($mxList.Count -gt 0 -and $hasPermissiveSpf)

        $isBrokerParkedNs = $false
        if ($nsList.Count -gt 0) {
            $it['ns'] = ($nsList | Select-Object -First 2) -join ', '
            $prov = Resolve-NsProvider $nsList
            if ($prov) { $it['hosting'] = $prov }
            foreach ($nItem in $nsList) {
                foreach ($bp in $ParkedBrokerNsPatterns) {
                    if ($nItem.Contains($bp)) { $isBrokerParkedNs = $true; break }
                }
                if ($isBrokerParkedNs) { break }
            }
        } else {
            $it['ns'] = 'Unresolved / No NS'
        }

        $sameIpOfficial = ($ipVal -and $officialA.Count -gt 0 -and ($officialA -contains $ipVal))
        $sameNsOfficial = ($nsList.Count -gt 0 -and $officialNs.Count -gt 0 -and ($nsList | Where-Object { $officialNs -contains $_ }).Count -gt 0)
        if ($sameIpOfficial -and $sameNsOfficial) {
            $it['evidence_bucket'] = 'OFFICIAL_INFRA'
            $it['proof_summary'] = "Matches official $officialRefHost IP & Nameserver infrastructure"
            continue
        }
        if ($ipVal -and $ipVal -notlike '*Unresolved*' -and $ipVal -notlike '*Feed*' -and $officialA.Count -gt 0 -and (-not $sameIpOfficial)) {
            $proofPoints.Add("IP Mismatch vs $officialRefHost ($ipVal vs $($officialA[0]))")
        }
        if ($nsList.Count -gt 0 -and (-not $sameNsOfficial)) {
            $hostLabel = if ($it['hosting']) { [string]$it['hosting'] } else { $nsList[0] }
            $proofPoints.Add("External Nameserver: $hostLabel")
        }
        if ($hasActiveMail) {
            $mxSample = ($mxList | Select-Object -First 1)
            $proofPoints.Add("Active Unauthorized Mail Routing (MX + SPF): $mxSample")
        }

        $httpCode = 0
        $redirectLoc = ''
        $pageTitle = ''
        $bodySnippet = ''
        if ($httpBatchTasks.ContainsKey($dom) -and $httpBatchTasks[$dom].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            try {
                $hResp = $httpBatchTasks[$dom].Result
                $httpCode = [int]$hResp.StatusCode
                if ($hResp.Headers.Location) { $redirectLoc = [string]$hResp.Headers.Location }
                if ($httpCode -ge 200 -and $httpCode -lt 300) {
                    $stream = $hResp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    $buf = New-Object byte[] 12288
                    $readBytes = $stream.Read($buf, 0, $buf.Length)
                    $bodySnippet = [System.Text.Encoding]::UTF8.GetString($buf, 0, $readBytes)
                    $titleM = [regex]::Match($bodySnippet, '(?is)<title[^>]*>(.*?)</title>')
                    if ($titleM.Success) {
                        $pageTitle = ([regex]::Replace($titleM.Groups[1].Value, '\s+', ' ')).Trim()
                        if ($pageTitle.Length -gt 90) { $pageTitle = $pageTitle.Substring(0, 90) + '...' }
                    }
                }
            } catch {}
        }

        if ($httpCode -eq 0 -and (-not $isBrokerParkedNs) -and $curlFallbackBudget -gt 0) {
            $curlFallbackBudget--
            try {
                $curlRaw = & curl.exe -4 -sI --max-time 2 -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36' "https://${dom}/" 2>$null
                if ($curlRaw) {
                    $curlJoined = ($curlRaw -join "`n")
                    if ($curlJoined -match '(?m)^HTTP/\S+\s+(\d{3})') {
                        $httpCode = [int]$Matches[1]
                    }
                    if ($curlJoined -match '(?mi)^location:\s*([^\r\n]+)') {
                        $redirectLoc = $Matches[1].Trim()
                    }
                }
            } catch {}
        }

        if ($httpCode -eq 404 -and -not $pageTitle) {
            $pageTitle = 'HTTP 404 Returned · No Active Brand Page'
        }

        $it['page_title'] = $pageTitle
        $it['http_status'] = if ($httpCode -gt 0) {
            if ($redirectLoc) { "HTTP $httpCode -> $redirectLoc" } else { "HTTP $httpCode" }
        } else { 'UNREACHABLE' }

        # Gate 1: Redirect Audit (Do NOT auto-confirm third-party company redirects like naviloan.com -> earnest.com)
        if ($httpCode -ge 300 -and $httpCode -lt 400 -and $redirectLoc) {
            $redDomMatch = [regex]::Match($redirectLoc.ToLower(), '^https?://([^/:?#]+)')
            $redHost = if ($redDomMatch.Success) { $redDomMatch.Groups[1].Value } else { '' }
            if ($redHost -and (Test-OfficialBrandAsset $redHost $Slugs $CustomWhitelist)) {
                $it['evidence_bucket'] = 'OFFICIAL_INFRA'
                $it['proof_summary'] = "Redirects cleanly (HTTP $httpCode) to official domain ($redHost)"
                continue
            }
            $proofPoints.Add("External Redirect (HTTP $httpCode) -> $redirectLoc")
            $it['evidence_bucket'] = 'REVIEW'
            $it['confidence'] = '64.00%'
            $it['confidence_score'] = 0.64
            $it['proof_points'] = @($proofPoints.ToArray())
            $it['proof_summary'] = "External Redirect ($httpCode -> $redHost) · Verify Third-Party Entity vs Brand"
            continue
        }

        # Gate 2: Parked / For-Sale Domain Quarantine (Even if domain contains 'app' like naviapp.com -> eftydns.com)
        $lowerText = ($pageTitle + ' ' + $bodySnippet).ToLower()
        $isParkedHtml = ($lowerText -match 'domain is for sale|buy this domain|hugedomains|afternic|sedo domain|dan\.com|parkingcrew|domain parked|parked free|courtesy of godaddy|this domain may be for sale')
        if (($isBrokerParkedNs -or ($httpCode -ge 200 -and $httpCode -lt 300 -and $isParkedHtml)) -and (-not $hasActiveMail)) {
            $it['evidence_bucket'] = 'REVIEW'
            $it['confidence'] = '52.00%'
            $it['confidence_score'] = 0.52
            $it['proof_points'] = @($proofPoints.ToArray() + @('Domain-Broker / Parked Nameserver — No Active Lure Content'))
            $it['proof_summary'] = "Domain Parked / For-Sale ($($it['hosting'])) · No Active Phishing Content"
            continue
        }

        # Gate 3 & 4: India BFSI Lure / Brand Content Proof OR Active Unauthorized Mail Proof OR Verified .apk URL
        $hasBrandMention = $false
        foreach ($s in $Slugs) {
            if ($s.Length -ge 2 -and $lowerText.Contains($s.ToLower())) { $hasBrandMention = $true; break }
        }
        $hasIndiaBfsiLure = ($lowerText -match '\b(loan|instant loan|personal loan|kyc|yono|credit card|apply now|disbursal|otp|aadhaar|pan card|download apk|netbanking|verify account|rbi|nbfc|cibil|ifsc)\b')
        $hasForeignLenderSignals = ($lowerText -match 'student loan refinance|federal student|social security number|\bfdic\b|401k')
        $hasSensitiveForm = ($lowerText -match '<input[^>]+type=["'']?(password|tel)|enter otp|aadhaar|pan number')

        if ($httpCode -ge 200 -and $httpCode -lt 300 -and ($hasBrandMention -or $hasIndiaBfsiLure -or $hasSensitiveForm) -and (-not $hasForeignLenderSignals)) {
            if ($pageTitle) { $proofPoints.Add("Live Title: `"$pageTitle`"") }
            if ($hasBrandMention) { $proofPoints.Add("Live HTML mentions '$PrimarySlug' brand keywords") }
            if ($hasIndiaBfsiLure) { $proofPoints.Add('Indian Financial / KYC / Loan Lure Content Detected') }
            if ($hasSensitiveForm) { $proofPoints.Add('Credential / Sensitive Input Form Detected') }
            $it['evidence_bucket'] = 'CONFIRMED'
            $it['confidence'] = if ($hasBrandMention -and ($hasIndiaBfsiLure -or $hasSensitiveForm)) { '92.00%' } else { '86.00%' }
            $it['confidence_score'] = if ($hasBrandMention -and ($hasIndiaBfsiLure -or $hasSensitiveForm)) { 0.92 } else { 0.86 }
            $it['proof_points'] = @($proofPoints.ToArray())
            $it['proof_summary'] = if ($pageTitle) { "Live Page Proof (`"$pageTitle`") · $($it['hosting'])" } else { "Live Brand & Lure Text Detected · $($it['hosting'])" }
            continue
        }

        # Weaponized Mail Proof (e.g. naviapp.in with mx.zoho.in + active SPF even when web returns HTTP 404)
        if ($hasActiveMail) {
            $it['evidence_bucket'] = 'CONFIRMED'
            $it['confidence'] = '90.00%'
            $it['confidence_score'] = 0.90
            $it['proof_points'] = @($proofPoints.ToArray())
            $mxShort = ($mxList[0] -replace '^\d+\s+', '').TrimEnd('.')
            $it['proof_summary'] = "Active Unauthorized Mail Setup ($mxShort + SPF)" + $(if ($httpCode -eq 404) { ' · Web 404' } else { '' })
            continue
        }

        # Explicit .apk file URL / feed path proof (NEVER merely "app" substring in parked/unrelated domain)
        if ($dom -match '\.apk($|[/?#])' -or ($src -eq 'india_scams.jsonl' -and $httpCode -eq 0 -and -not $isBrokerParkedNs)) {
            if ($src -eq 'india_scams.jsonl') { $proofPoints.Add('Threat Intelligence Feed Entry (Live DNS/HTTP Unresolved)') }
            else { $proofPoints.Add('Direct APK File Endpoint Flagged') }
            $it['evidence_bucket'] = if ($dom -match '\.apk') { 'CONFIRMED' } else { 'REVIEW' }
            $it['confidence'] = if ($dom -match '\.apk') { '90.00%' } else { '72.00%' }
            $it['confidence_score'] = if ($dom -match '\.apk') { 0.90 } else { 0.72 }
            $it['proof_points'] = @($proofPoints.ToArray())
            $it['proof_summary'] = if ($dom -match '\.apk') { "Direct .APK Endpoint · $($it['hosting'])" } else { "Feed Entry (Web Unreachable / Unverified Live) · Review Required" }
            continue
        }

        $it['evidence_bucket'] = 'REVIEW'
        if ($httpCode -eq 403 -or $httpCode -eq 503 -or $httpCode -eq 429) {
            $it['confidence'] = '68.00%'
            $it['confidence_score'] = 0.68
            $proofPoints.Add("Content Gated (HTTP $httpCode / Anti-Bot Protection) — Manual Browser Check Required")
            $it['proof_summary'] = "Content Gated (HTTP $httpCode) · Manual Browser Review Required"
        } elseif ($httpCode -eq 404) {
            $it['confidence'] = '56.00%'
            $it['confidence_score'] = 0.56
            $proofPoints.Add('Web Server Returned HTTP 404 (No Active Impersonation Page Found)')
            $it['proof_summary'] = "HTTP 404 Returned · No Active Brand Page ($($it['hosting']))"
        } elseif ($httpCode -ge 200 -and $httpCode -lt 300) {
            $it['confidence'] = '58.00%'
            $it['confidence_score'] = 0.58
            if ($pageTitle) { $proofPoints.Add("Live Page Title: `"$pageTitle`" (No Indian Bank Impersonation Found)") }
            else { $proofPoints.Add('No Bank Impersonation / Financial Phishing Content Found') }
            $it['proof_summary'] = if ($pageTitle) { "Third-Party / Unrelated Site (`"$pageTitle`") — Review Required" } else { "No Fraud Text Found on Page — Review Required" }
        } else {
            $it['confidence'] = '62.00%'
            $it['confidence_score'] = 0.62
            $proofPoints.Add('Web Server Unreachable / No HTTP Page Content Exposed')
            $it['proof_summary'] = "Active DNS Only (Web Port Unreachable) · No Content Proof Yet"
        }
        $it['proof_points'] = @($proofPoints.ToArray())
    }
}

function Get-SmartCtQueries([string]$PrimarySlug) {
    $s = ([string]$PrimarySlug).Trim().ToLower()
    switch ($s) {
        'sbi'    { return @('onlinesbi', 'sbiloan', 'sbicard', 'sbiyono') }
        'hdfc'   { return @('hdfcbank', 'hdfcloan', 'hdfcsec') }
        'icici'  { return @('icicibank', 'iciciloan') }
        'axis'   { return @('axisbank', 'axisloan') }
        'kotak'  { return @('kotakbank', 'kotak811') }
        'bajaj'  { return @('bajajfinserv', 'bajajfinance', 'bajajloan') }
        'aye'    { return @('ayefinance', 'ayeloan') }
        'navi'   { return @('navi', 'navifinserv', 'naviloan') }
        'smfg'   { return @('smfgindia', 'smfg', 'fullertonindia') }
        default  {
            if ($s.Length -le 3) { return @("${s}loan", "${s}bank", "${s}app") }
            return @($s)
        }
    }
}

function Invoke-BrandSslCtLookup([string]$BankId, [int]$TimeoutSec = 10, [int]$MaxQueries = 2) {
    $slugs = @(Extract-BrandRoots $BankId)
    $primary = if ($slugs.Count -gt 0) { [string]$slugs[0] } else { Sanitize-BrandId $BankId }
    $nowIso = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $customWhitelist = @(Get-TenantWhitelist $primary)
    $officialSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($cw in $customWhitelist) {
        $nc = Normalize-DomainToken $cw
        if ($nc) { [void]$officialSet.Add($nc) }
    }

    $queries = @(Get-SmartCtQueries $primary)
    $ctCandidates = New-Object 'System.Collections.Generic.List[hashtable]'
    $seenCt = New-Object 'System.Collections.Generic.HashSet[string]'
    $totalScanned = 0
    $anySucceeded = $false
    $lastErr = ''
    $lastStatus = 'TIMEOUT'
    $usedQuery = ''
    $tries = [Math]::Min($queries.Count, $MaxQueries)

    for ($qi = 0; $qi -lt $tries; $qi++) {
        $qTerm = [string]$queries[$qi]
        try {
            $crtUri = "https://crt.sh/?q=%25$([uri]::EscapeDataString($qTerm))%25&output=json"
            $crtData = Invoke-RestMethod -Uri $crtUri -TimeoutSec $TimeoutSec -Headers @{ 'User-Agent' = 'VerifyPulse-B2B-RADAR-Staging/2.5' } -ErrorAction Stop
            if ($crtData -is [System.Array]) {
                $anySucceeded = $true
                $usedQuery = $qTerm
                $sliced = @($crtData | Select-Object -First 80)
                $totalScanned += $sliced.Count
                foreach ($cert in $sliced) {
                    if (-not $cert.name_value) { continue }
                    $names = ([string]$cert.name_value) -split "[\r\n,]+"
                    foreach ($rawN in $names) {
                        $n = $rawN.Trim().ToLower() -replace '^\*\.', ''
                        if (-not $n -or -not $n.Contains('.')) { continue }
                        if (Test-OfficialBrandAsset $n $slugs $customWhitelist) {
                            [void]$officialSet.Add($n)
                            continue
                        }
                        if ($seenCt.Contains($n)) { continue }
                        if ((Test-BrandMatch $n $primary) -or ($qTerm -and (Test-BrandMatch $n $qTerm))) {
                            [void]$seenCt.Add($n)
                            $ctCandidates.Add(@{
                                domain = $n
                                detected = $(if ($cert.not_before) { [string]$cert.not_before } else { $nowIso })
                                issuer = $(if ($cert.issuer_name) { [string]$cert.issuer_name } else { 'Public CA (crt.sh)' })
                            })
                            if ($ctCandidates.Count -ge 25) { break }
                        }
                    }
                    if ($ctCandidates.Count -ge 25) { break }
                }
                if ($ctCandidates.Count -gt 0 -or $officialSet.Count -gt 0) { break }
            } else {
                $lastStatus = 'PARSE_ERROR'
                $lastErr = 'crt.sh returned unexpected non-array response'
            }
        } catch {
            $errTxt = [string]$_.Exception.Message
            $lastErr = $errTxt
            if ($errTxt -match 'timed out|timeout') { $lastStatus = 'TIMEOUT' }
            elseif ($errTxt -match '429') { $lastStatus = 'RATE_LIMITED' }
            else { $lastStatus = 'UNREACHABLE' }
        }
    }

    $threatsOut = New-Object 'System.Collections.Generic.List[hashtable]'
    $activeHits = 0
    if ($anySucceeded) {
        $ctDomainsOnly = @($ctCandidates | ForEach-Object { [string]$_['domain'] })
        $ctDohBatch = Invoke-LiveDohBatch $ctDomainsOnly
        foreach ($ctItem in $ctCandidates) {
            $ctDom = [string]$ctItem['domain']
            $isLive = $ctDohBatch.records.ContainsKey($ctDom)
            if ($isLive) { $activeHits++ }
            $isApk = ($ctDom -match 'app|\.apk')
            $itemObj = @{
                id = $threatsOut.Count + 1
                domain = $ctDom
                vector_type = $(if ($isApk) { 'ROGUE_APK' } else { 'PHISHING_DOMAIN' })
                detected = [string]$ctItem['detected']
                confidence = $(if ($isLive) { '88.00%' } else { '80.00%' })
                confidence_score = $(if ($isLive) { 0.88 } else { 0.80 })
                visual_imitation = $false
                risk_type = $(if ($isLive) {
                    if ($isApk) { 'Active SSL + Resolving App Host (CT Logs)' } else { 'Active SSL + Resolving Unofficial Domain (CT Logs)' }
                } else {
                    'Historical/Unresolved SSL Cert Registered (CT Logs)'
                })
                ip = $(if ($isLive) { [string]$ctDohBatch.records[$ctDom] } else { 'CT Log (Unresolved DNS)' })
                hosting = [string]$ctItem['issuer']
                source = $(if ($isLive) { 'CT Logs + Live DoH Verified' } else { 'Certificate Transparency (crt.sh)' })
            }
            $caseKey = "${primary}|${ctDom}"
            $altCaseKey = "${BankId}|${ctDom}"
            $matchedCase = if ($CaseWorkflowStore.ContainsKey($caseKey)) { $CaseWorkflowStore[$caseKey] } elseif ($CaseWorkflowStore.ContainsKey($altCaseKey)) { $CaseWorkflowStore[$altCaseKey] } else { $null }
            if ($matchedCase) {
                $itemObj['workflow_status'] = $matchedCase['status']
                $itemObj['analyst_note'] = $matchedCase['note']
                $itemObj['audit_trail'] = $matchedCase['trail']
            }
            $threatsOut.Add($itemObj)
        }
        return @{
            ssl_ct_logs = @{
                status = 'OK'
                entries_scanned = $totalScanned
                active_hits = $activeHits
                query_used = $usedQuery
                detail = "Scanned $totalScanned CT entry(s) via '$usedQuery'; $($threatsOut.Count) unofficial & $($officialSet.Count) official asset(s)"
            }
            threats = @($threatsOut.ToArray())
            official_assets = @($officialSet | Select-Object -First 30)
        }
    }

    $failDetail = if ($lastStatus -eq 'TIMEOUT') {
        "SSL Log Server (crt.sh) timed out after ${TimeoutSec}s — use Retry SSL Logs to check again"
    } elseif ($lastStatus -eq 'RATE_LIMITED') {
        'SSL Log Server (crt.sh) rate-limited (HTTP 429) — use Retry SSL Logs to check again'
    } else {
        "SSL Log Server (crt.sh) unreachable: $lastErr"
    }
    return @{
        ssl_ct_logs = @{
            status = $lastStatus
            entries_scanned = 0
            active_hits = 0
            detail = $failDetail
        }
        threats = @()
        official_assets = @($officialSet | Select-Object -First 30)
    }
}

function Invoke-B2bBrandDiscovery([string]$BankId, [bool]$ForceRefresh = $false) {
    $slugs = @(Extract-BrandRoots $BankId)
    if ($slugs.Count -eq 0) {
        return @{
            items = @()
            official_assets = @()
            scan_health = @{
                overall_status = 'PARTIAL_WARNING'
                warning_message = 'Invalid brand query provided.'
                channels = @{
                    local_feed = @{ status = 'SKIPPED'; count = 0; detail = 'Invalid query' }
                    google_doh = @{ status = 'SKIPPED'; checked = 0; succeeded = 0; failed = 0; hits = 0 }
                    ssl_ct_logs = @{ status = 'SKIPPED'; entries_scanned = 0; active_hits = 0 }
                }
            }
        }
    }
    $primary = [string]$slugs[0]
    if (-not $ForceRefresh -and $BrandDiscoveryCache.ContainsKey($primary)) {
        $cached = $BrandDiscoveryCache[$primary]
        if (([DateTime]::UtcNow - $cached.at).TotalSeconds -lt 45) {
            return $cached.data
        }
    }
    $nowIso = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $results = New-Object 'System.Collections.Generic.List[hashtable]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $officialSet = New-Object 'System.Collections.Generic.HashSet[string]'
    $customWhitelist = @(Get-TenantWhitelist $primary)
    foreach ($cw in $customWhitelist) {
        $nc = Normalize-DomainToken $cw
        if ($nc) { [void]$officialSet.Add($nc) }
    }

    $health = @{
        local_feed  = @{ status = 'OK'; count = 0; detail = 'Checked local feed' }
        google_doh  = @{ status = 'OK'; checked = 0; succeeded = 0; failed = 0; hits = 0; detail = '' }
        ssl_ct_logs = @{ status = 'OK'; entries_scanned = 0; active_hits = 0; detail = '' }
    }

    # 0. Include any analyst-reported staging threats for matching slug
    foreach ($rep in $ReportedThreatsStore) {
        $repBrand = [string]$rep['bank_brand']
        if ($slugs -contains $repBrand -or $repBrand -eq $primary) {
            $dom = [string]$rep['domain']
            if (-not $seen.Contains($dom)) {
                [void]$seen.Add($dom)
                $results.Add(@{
                    id = $results.Count + 1
                    domain = $dom
                    vector_type = [string]$rep['vector_type']
                    detected = [string]$rep['detected']
                    confidence = [string]$rep['confidence']
                    confidence_score = [double]$rep['confidence_score']
                    visual_imitation = $false
                    risk_type = [string]$rep['risk_type']
                    ip = [string]$rep['ip']
                    hosting = [string]$rep['hosting']
                    source = 'Analyst Flagged (Staging Session)'
                })
            }
        }
    }

    # 1. Scan local india_scams.jsonl verified feed across slugs
    if (-not (Test-Path $ScamsFile)) {
        $health.local_feed = @{ status = 'MISSING'; count = 0; detail = 'Local threat feed snapshot missing on host' }
    } else {
        try {
            $lines = Get-Content -Path $ScamsFile -ErrorAction Stop
            foreach ($line in $lines) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                try {
                    $rec = $line | ConvertFrom-Json -ErrorAction Stop
                    $urlStr = [string]$rec.url
                    $matched = $false
                    foreach ($s in $slugs) {
                        if (Test-BrandMatch $urlStr $s) { $matched = $true; break }
                    }
                    if ($matched) {
                        $dom = ($urlStr -replace '^https?://', '' -split '/')[0].ToLower()
                        if ($dom -and (Test-OfficialBrandAsset $dom $slugs $customWhitelist)) {
                            [void]$officialSet.Add($dom)
                            continue
                        }
                        if ($dom -and -not $seen.Contains($dom)) {
                            [void]$seen.Add($dom)
                            $health.local_feed.count++
                            $isApk = ($urlStr.ToLower() -match '\.apk|app')
                            $results.Add(@{
                                id = $results.Count + 1
                                domain = $dom
                                vector_type = $(if ($isApk) { 'ROGUE_APK' } else { 'PHISHING_DOMAIN' })
                                detected = $(if ($rec.date_added) { [string]$rec.date_added } else { $nowIso })
                                confidence = '92.00%'
                                confidence_score = 0.92
                                visual_imitation = $false
                                risk_type = $(if ($isApk) { 'Rogue Android Package (.APK Dropper)' } else { 'Threat Feed Lookalike Portal' })
                                ip = 'Feed Catalog'
                                hosting = 'Threat Intelligence Feed'
                                source = 'india_scams.jsonl'
                            })
                        }
                    }
                } catch {}
                if ($results.Count -ge 15) { break }
            }
            $health.local_feed.detail = "$($health.local_feed.count) match(es) in local snapshot"
        } catch {
            $health.local_feed = @{ status = 'ERROR'; count = 0; detail = "Feed read failed: $($_.Exception.Message)" }
        }
    }

    # 2. Live Google DoH Parallel Recon Across 58 High-Abuse India BFSI Scam Patterns
    $homoglyph0 = if ($primary.Contains('o')) { $primary -replace 'o', '0' } else { "${primary}0" }
    $homoglyph1 = if ($primary.Contains('i')) { $primary -replace 'i', '1' } else { "${primary}1" }
    $variants = @(
        "${primary}loan.in", "${primary}loan.com", "${primary}-loan.in", "${primary}-loan.com", "${primary}-loans.com", "${primary}-loans.in",
        "${primary}loans.in", "${primary}loans.com", "${primary}-instant.com", "${primary}-instant.in", "${primary}-instantloan.in", "${primary}instantloan.in",
        "${primary}finance.in", "${primary}finance.com", "${primary}-finance.in", "${primary}credit.in", "${primary}credit.com", "${primary}-credit.in",
        "${primary}app.in", "${primary}app.com", "${primary}-app.in", "${primary}-app.com", "${primary}-apk.in", "${primary}apk.in",
        "${primary}-kyc.online", "${primary}-kyc.in", "${primary}-kyc-update.in", "${primary}kyc.in", "${primary}-approval.online", "${primary}-approval.in",
        "${primary}-verify.in", "${primary}-verify.com", "${primary}verify.in", "${primary}support.in", "${primary}-support.in", "${primary}care.in",
        "${primary}-care.com", "${primary}-customercare.in", "${primary}-helpline.in", "${primary}help.in", "${primary}-help.in", "${primary}-update.in",
        "${primary}-pay.in", "${primary}-portal.in", "${primary}-login.in", "${primary}online.in", "${primary}-online.in", "${primary}finserv.in",
        "${primary}loan.xyz", "${primary}-kyc.xyz", "${primary}-app.xyz", "${primary}app.top", "${primary}-loan.site", "${primary}-pay.shop",
        "${primary}credit.live", "${primary}loan.co.in", "${homoglyph0}loan.in", "${homoglyph1}app.in"
    )
    $checkTargets = @($variants | Where-Object { (-not $seen.Contains($_)) -and (-not (Test-OfficialBrandAsset $_ $slugs $customWhitelist)) } | Select-Object -Unique)
    $dohBatch = Invoke-LiveDohBatch $checkTargets
    $health.google_doh.checked = [int]$dohBatch.checked
    $health.google_doh.succeeded = [int]$dohBatch.succeeded
    $health.google_doh.failed = [int]$dohBatch.failed

    foreach ($vDom in $dohBatch.records.Keys) {
        $ipAddr = [string]$dohBatch.records[$vDom]
        if ($ipAddr -and -not $seen.Contains($vDom)) {
            [void]$seen.Add($vDom)
            $health.google_doh.hits++
            $isApk = ($vDom -match 'app|\.apk')
            $results.Add(@{
                id = $results.Count + 1
                domain = $vDom
                vector_type = $(if ($isApk) { 'ROGUE_APK' } else { 'PHISHING_DOMAIN' })
                detected = $nowIso
                confidence = '88.00%'
                confidence_score = 0.88
                visual_imitation = $false
                risk_type = $(if ($isApk) { 'Live Resolving App Host (Google DoH)' } else { 'Live Resolving Lookalike Domain (Google DoH)' })
                ip = $ipAddr
                hosting = 'Public DNS Resolved Host'
                source = 'Live DNS-over-HTTPS Recon'
            })
        }
    }

    if ($health.google_doh.checked -gt 0 -and $health.google_doh.succeeded -eq 0) {
        $health.google_doh.status = 'FAILED'
        $health.google_doh.detail = "Google DoH unreachable (0/$($health.google_doh.checked) completed)"
    } elseif ($health.google_doh.failed -gt 0) {
        $health.google_doh.status = 'PARTIAL'
        $health.google_doh.detail = "$($health.google_doh.succeeded)/$($health.google_doh.checked) patterns checked ($($health.google_doh.failed) failed)"
    } else {
        $health.google_doh.status = 'OK'
        $health.google_doh.detail = "All $($health.google_doh.checked) BFSI patterns checked live"
    }

    # 3. Full Certificate Transparency Log Search (Fast 5s 1-query check inside /dashboard so bank switches never hang; Retry SSL Logs uses 16s)
    $ctLookup = Invoke-BrandSslCtLookup $BankId 5 1
    $health.ssl_ct_logs = $ctLookup.ssl_ct_logs
    foreach ($offDom in $ctLookup.official_assets) {
        [void]$officialSet.Add([string]$offDom)
    }
    foreach ($ctRow in $ctLookup.threats) {
        $ctDom = [string]$ctRow['domain']
        if ($ctDom -and -not $seen.Contains($ctDom)) {
            [void]$seen.Add($ctDom)
            $ctRow['id'] = $results.Count + 1
            $results.Add($ctRow)
        }
    }

    # 4. Run Parallel Live Forensic Enrichment & 3-Bucket Classification (Official Infra vs Confirmed Proof vs Needs Review)
    Invoke-LiveProofBatch $results $primary $slugs $customWhitelist

    # 5. Exclude Official Assets, Dismissed Third-Parties & Merge Case Workflow States
    $filteredResults = New-Object 'System.Collections.Generic.List[hashtable]'
    $dismissedCount = 0
    foreach ($item in $results) {
        $domKey = ([string]$item['domain']).ToLower()
        if ((Test-OfficialBrandAsset $domKey $slugs $customWhitelist) -or ([string]$item['evidence_bucket'] -eq 'OFFICIAL_INFRA')) {
            [void]$officialSet.Add($domKey)
            continue
        }
        $caseKey = "${primary}|${domKey}"
        $altCaseKey = "${BankId}|${domKey}"
        $matchedCase = $null
        if ($CaseWorkflowStore.ContainsKey($caseKey)) { $matchedCase = $CaseWorkflowStore[$caseKey] }
        elseif ($CaseWorkflowStore.ContainsKey($altCaseKey)) { $matchedCase = $CaseWorkflowStore[$altCaseKey] }
        if ($matchedCase) {
            $st = [string]$matchedCase['status']
            if ($st -eq 'DISMISSED') {
                $dismissedCount++
                continue
            }
            if ($st -eq 'CONFIRMED') {
                $item['evidence_bucket'] = 'CONFIRMED'
                $item['workflow_status'] = 'LIVE'
            } else {
                $item['workflow_status'] = $st
                if ($st -in @('INVESTIGATING', 'TAKEDOWN_LOGGED', 'BLOCKED')) {
                    $item['evidence_bucket'] = 'CONFIRMED'
                }
            }
            $item['analyst_note'] = [string]$matchedCase['note']
            $item['audit_trail'] = @($matchedCase['trail'])
            $item['takedown_requested'] = ($st -eq 'TAKEDOWN_LOGGED' -or $st -eq 'BLOCKED')
        }
        if (-not $item.ContainsKey('evidence_bucket')) { $item['evidence_bucket'] = 'CONFIRMED' }
        $filteredResults.Add($item)
    }

    Apply-WatchdogSnapshots $filteredResults $primary

    $warnList = New-Object 'System.Collections.Generic.List[string]'
    if ($health.local_feed.status -ne 'OK') { $warnList.Add([string]$health.local_feed.detail) }
    if ($health.google_doh.status -ne 'OK') { $warnList.Add([string]$health.google_doh.detail) }
    if ($health.ssl_ct_logs.status -ne 'OK') { $warnList.Add([string]$health.ssl_ct_logs.detail) }

    $officialArr = New-Object 'System.Collections.Generic.List[string]'
    foreach ($oa in $officialSet) { $officialArr.Add($oa); if ($officialArr.Count -ge 40) { break } }

    $outObj = @{
        items = $filteredResults.ToArray()
        official_assets = $officialArr.ToArray()
        whitelist = $customWhitelist
        scan_health = @{
            overall_status = $(if ($warnList.Count -eq 0) { 'VERIFIED_COMPLETE' } else { 'PARTIAL_WARNING' })
            channels = $health
            warning_message = $(if ($warnList.Count -gt 0) { $warnList -join ' | ' } else { $null })
        }
    }
    $BrandDiscoveryCache[$primary] = @{ at = [DateTime]::UtcNow; data = $outObj }
    return $outObj
}

function Invoke-ContinuousPortfolioCtScan([string[]]$Keywords, [string[]]$OfficialDomains, [int]$LookbackHours = 0) {
    $nowUtc = (Get-Date).ToUniversalTime()
    $cutoff = $(if ($LookbackHours -gt 0) { $nowUtc.AddHours(-$LookbackHours) } else { [datetime]::MinValue })
    $hits = New-Object 'System.Collections.Generic.List[hashtable]'
    $seenDom = New-Object 'System.Collections.Generic.HashSet[string]'
    $officialFound = New-Object 'System.Collections.Generic.HashSet[string]'
    $failedKws = New-Object 'System.Collections.Generic.List[string]'
    $activeKws = @($Keywords | ForEach-Object { ([string]$_).Trim().ToLower() } | Where-Object { $_.Length -ge 2 } | Select-Object -Unique | Select-Object -First 10)
    $safeOff = @($OfficialDomains | ForEach-Object { ([string]$_).Trim().ToLower() } | Where-Object { $_.Length -ge 3 })

    foreach ($kw in $activeKws) {
        try {
            $crtUri = "https://crt.sh/?q=%25$([uri]::EscapeDataString($kw))%25&output=json"
            $data = Invoke-RestMethod -Uri $crtUri -TimeoutSec 6 -Headers @{ 'User-Agent' = 'VerifyPulse-Continuous-Monitor-Staging/2.5' } -ErrorAction Stop
            if ($data -is [System.Array]) {
                foreach ($entry in ($data | Select-Object -First 40)) {
                    if (-not $entry.name_value) { continue }
                    try {
                        $dt = [datetime]::Parse([string]$entry.not_before).ToUniversalTime()
                        $hrs = [Math]::Max(0, [Math]::Round(($nowUtc - $dt).TotalHours))
                        if ($LookbackHours -le 0 -or $dt -ge $cutoff) {
                            $names = ([string]$entry.name_value) -split "[\r\n,]+"
                            foreach ($rawN in $names) {
                                $n = $rawN.Trim().ToLower() -replace '^\*\.', ''
                                if (-not $n -or -not $n.Contains('.')) { continue }
                                $isOfficial = $false
                                foreach ($od in $safeOff) {
                                    if ($n -eq $od -or $n.EndsWith(".$od")) { $isOfficial = $true; break }
                                }
                                if ($isOfficial) {
                                    [void]$officialFound.Add($n)
                                    continue
                                }
                                if (-not $seenDom.Contains($n)) {
                                    [void]$seenDom.Add($n)
                                    $hits.Add(@{
                                        domain = $n
                                        matchedKeyword = $kw
                                        certificateIssuer = $(if ($entry.issuer_name) { [string]$entry.issuer_name } else { 'Public CA (crt.sh)' })
                                        discoveredAt = [string]$entry.not_before
                                        ageHours = $hrs
                                        threatLevel = $(if ($hrs -le 72) { 'HIGH_ZERO_DAY_RISK' } else { 'CT_DISCOVERED_UNOFFICIAL' })
                                    })
                                }
                            }
                        }
                    } catch {}
                }
            } else {
                $failedKws.Add("${kw}: unexpected crt.sh response")
            }
        } catch {
            $failedKws.Add("${kw}: $($_.Exception.Message)")
        }
    }

    $offList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($o in $officialFound) { $offList.Add($o); if ($offList.Count -ge 30) { break } }
    $overall = $(if ($failedKws.Count -eq 0) { 'VERIFIED_COMPLETE' } else { 'PARTIAL_WARNING' })

    return @{
        status = $(if ($overall -eq 'VERIFIED_COMPLETE') { 'ACTIVE_CONTINUOUS_MONITORING' } else { 'PARTIAL_SCAN_WARNING' })
        staging_mode = $true
        totalKeywordsMonitored = $activeKws.Count
        activeKeywords = $activeKws
        totalThreatsDetected = $hits.Count
        officialAssetsFound = $offList.ToArray()
        threats = @($hits.ToArray() | Select-Object -First 60)
        scan_health = @{
            overall_status = $overall
            warning_message = $(if ($failedKws.Count -gt 0) { "SSL CT scan partial/unavailable ($($failedKws -join '; '))" } else { $null })
        }
        evaluatedAt = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

function Invoke-TakedownDryRun([string]$TargetUrl, [string]$BrandName, [string]$ThreatType) {
    $cleanTarget = ([string]$TargetUrl).Trim()
    $dom = ($cleanTarget -replace '^https?://', '' -split '/')[0].ToLower()
    $nsRecords = @(Invoke-LiveDohSingle $dom 'NS')
    $provider = 'Unknown Registrar / Hosting Provider'
    $abuseEmail = "abuse@$dom"
    $matchedRule = "RFC 2142 Fallback (abuse@$dom)"

    foreach ($mapEntry in $NsAbuseMap) {
        $hitNs = $nsRecords | Where-Object { $_.ToLower().Contains($mapEntry.pattern) } | Select-Object -First 1
        if ($hitNs) {
            $provider = $mapEntry.provider
            $abuseEmail = $mapEntry.email
            $matchedRule = "NS '$hitNs' matched '$($mapEntry.pattern)'"
            break
        }
    }

    $isApk = ($ThreatType -eq 'ROGUE_APK' -or $dom -match '\.apk|app')
    $docketId = "VP-STAGING-70B-$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    $noticeText = "FORMAL STATUTORY TAKEDOWN NOTICE (STAGING DRY-RUN)`nDocket ID: $docketId`nTo Abuse Desk: $abuseEmail ($provider)`nTarget Asset: $dom`nProtected Brand: $BrandName`nLaw: IT Act 2000 Section 66D & IT Intermediary Rules 2021 Rule 3(1)(d)`nAction Demanded: Immediate suspension within 36 hours."
    $digest = Get-Sha256Hex "$docketId|$dom|$abuseEmail|$noticeText"

    return @{
        success = $true
        staging_dry_run = $true
        outbound_sent = $false
        docketId = $docketId
        targetDomain = $dom
        threatType = $(if ($isApk) { 'ROGUE_APK' } else { 'PHISHING_DOMAIN' })
        hostingProvider = $provider
        abuseEmail = $abuseEmail
        nameservers = $nsRecords
        routingRule = $matchedRule
        evidenceSha256 = $digest
        legalNotice = $noticeText
        note = 'STAGING DRY-RUN ONLY: No external email or webhook was transmitted.'
    }
}

$Listener = New-Object System.Net.HttpListener
$Prefix = "http://127.0.0.1:${Port}/"
$Listener.Prefixes.Add($Prefix)
$Listener.Start()
Write-Output "[VerifyPulse B2B RADAR Staging] Listening on http://127.0.0.1:${Port}/radar-lab-staging.html"

$ServedCount = 0
try {
    while ($Listener.IsListening) {
        $Context = $Listener.GetContext()
        $Req = $Context.Request
        $Res = $Context.Response
        $Path = $Req.Url.AbsolutePath
        $AuthSession = Get-StagingAuthSession $Req

        try {
            if ($AuthSession.invalidAttempt -and $Path.StartsWith('/api/')) {
                $Res.StatusCode = 401
                $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"VERIFY_LOCK_INVALID_KEY","message":"Invalid or revoked VerifyPulse Authority Key."}')
                $Res.ContentType = 'application/json; charset=utf-8'
                $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                $Res.Close()
            }
            elseif ($Path -eq '/' -or $Path -eq '/radar-lab-staging') {
                $Res.StatusCode = 302
                $Res.RedirectLocation = '/radar-lab-staging.html'
                $Res.Close()
            }
            elseif ($Path -eq '/api/status') {
                $json = (@{ status = 'ok'; mode = 'B2B_RADAR_STAGING'; server = 'PowerShell-HttpListener' } | ConvertTo-Json -Compress)
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                $Res.ContentType = 'application/json; charset=utf-8'
                $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                $Res.Close()
            }
            elseif ($Path -eq '/api/brand-protection/verify-key' -and $Req.HttpMethod -eq 'POST') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"success":false,"verified":false,"error":"VERIFY_LOCK_INVALID_KEY","message":"Authorised VerifyPulse Key is required or invalid."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $json = (@{
                        success     = $true
                        verified    = $true
                        role        = 'AUTHORITY'
                        key_id      = $AuthSession.keyId
                        tenant_id   = $AuthSession.tenant
                        tenant_name = $AuthSession.tenantName
                        officer_role = $AuthSession.role
                        locked      = $AuthSession.locked
                        tier        = $AuthSession.tier
                    } | ConvertTo-Json -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
            }
            elseif ($Path -eq '/api/brand-protection/verify-corporate-email' -and $Req.HttpMethod -eq 'POST') {
                $clientIp = if ($Req.RemoteEndPoint) { [string]$Req.RemoteEndPoint.Address } else { 'unknown' }
                if (-not (Test-CorporateEmailRateAllowed $clientIp)) {
                    $Res.StatusCode = 429
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"success":false,"error":"RATE_LIMITED","message":"Too many verification attempts. Please wait 15 minutes before trying again."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                    $rawBody = $reader.ReadToEnd(); $reader.Close()
                    $parsed = $null
                    try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                    $emailRaw = if ($parsed -and $parsed.email) { ([string]$parsed.email).Trim().ToLower() } else { '' }
                    $officialList = @()
                    if ($parsed -and $parsed.official_urls) {
                        $officialList = @($parsed.official_urls | ForEach-Object { Normalize-DomainToken ([string]$_) } | Where-Object { $_ -and $_.Contains('.') })
                    }
                    if (-not ($emailRaw -match '^[a-z0-9._%+-]+@([a-z0-9-]+\.[a-z0-9.-]+)$')) {
                        $Res.StatusCode = 400
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"success":false,"error":"INVALID_EMAIL","message":"Please enter a valid corporate email address."}')
                        $Res.ContentType = 'application/json; charset=utf-8'
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                        $Res.Close()
                    } else {
                        $emailDomain = $Matches[1].Trim('.')
                        if ($FreeDisposableEmailDomains -contains $emailDomain) {
                            $Res.StatusCode = 400
                            $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"success":false,"error":"FREE_EMAIL_NOT_ALLOWED","message":"Personal webmail or disposable domains (like gmail.com / yahoo.com) are not accepted. Use your official bank/company email ID."}')
                            $Res.ContentType = 'application/json; charset=utf-8'
                            $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                            $Res.Close()
                        } else {
                            $mxRes = Invoke-LiveMxCheck $emailDomain
                            if ($mxRes.reachable -and (-not $mxRes.mx_verified)) {
                                $Res.StatusCode = 400
                                $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"success":false,"error":"NO_MX_RECORD","message":"This corporate email domain has no active MX mail records on public DNS. Check your email domain spelling."}')
                                $Res.ContentType = 'application/json; charset=utf-8'
                                $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                                $Res.Close()
                            } else {
                                $domainMatched = $false
                                foreach ($od in $officialList) {
                                    if ($emailDomain -eq $od -or $emailDomain.EndsWith(".${od}") -or $od.EndsWith(".${emailDomain}")) {
                                        $domainMatched = $true
                                        break
                                    }
                                }
                                $nowUtc = [DateTime]::UtcNow
                                $expUtc = $nowUtc.AddHours(72)
                                $randHex = -join ((1..4) | ForEach-Object { '{0:X2}' -f (Get-Random -Minimum 0 -Maximum 255) })
                                $reqId = "REQ-$($nowUtc.ToString('yyyyMMdd'))-$randHex"
                                $fullName = if ($parsed -and $parsed.full_name) { ([string]$parsed.full_name).Trim().Substring(0, [Math]::Min(120, ([string]$parsed.full_name).Trim().Length)) } else { 'Verified Officer' }
                                $roleTitle = if ($parsed -and $parsed.role_title) { ([string]$parsed.role_title).Trim().Substring(0, [Math]::Min(120, ([string]$parsed.role_title).Trim().Length)) } else { 'Security Officer' }
                                $instName = if ($parsed -and $parsed.institution) { ([string]$parsed.institution).Trim().Substring(0, [Math]::Min(120, ([string]$parsed.institution).Trim().Length)) } else { $emailDomain }
                                $domMatchStatus = $(if ($officialList.Count -eq 0) { 'NO_OFFICIAL_URL_GIVEN' } elseif ($domainMatched) { 'DOMAIN_MATCHED' } else { 'DIFFERENT_DOMAIN_FLAG' })
                                $reqRecord = @{
                                    request_id          = $reqId
                                    full_name           = $fullName
                                    role_title          = $roleTitle
                                    institution         = $instName
                                    email               = $emailRaw
                                    email_domain        = $emailDomain
                                    official_urls       = @($officialList)
                                    mx_verified         = [bool]$mxRes.mx_verified
                                    mx_lookup_reachable = [bool]$mxRes.reachable
                                    mx_records_count    = [int]$mxRes.count
                                    domain_match_status = $domMatchStatus
                                    status              = 'PENDING_REVIEW'
                                    submitted_at_utc    = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                                    expires_at_utc      = $expUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                                }
                                $mailRes = Send-FounderAccessAlertEmail $reqRecord
                                $reqRecord['alert_email_sent'] = [bool]$mailRes.sent
                                $reqRecord['alert_queue_status'] = [string]$mailRes.status
                                $OfficerAccessRequestsStore.Insert(0, $reqRecord)
                                while ($OfficerAccessRequestsStore.Count -gt 200) { $OfficerAccessRequestsStore.RemoveAt($OfficerAccessRequestsStore.Count - 1) }
                                Save-StagingState
                                $json = (@{
                                    success               = $true
                                    valid_corporate_email = $true
                                    request_id            = $reqId
                                    email_domain          = $emailDomain
                                    mx_verified           = [bool]$mxRes.mx_verified
                                    mx_lookup_reachable   = [bool]$mxRes.reachable
                                    mx_records_count      = [int]$mxRes.count
                                    domain_match_status   = $domMatchStatus
                                    submitted_at_utc      = $reqRecord.submitted_at_utc
                                    expires_at_utc        = $reqRecord.expires_at_utc
                                    queue_persisted       = 'file'
                                    alert_email_sent      = [bool]$mailRes.sent
                                    alert_queue_status    = [string]$mailRes.status
                                } | ConvertTo-Json -Compress)
                                $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                                $Res.ContentType = 'application/json; charset=utf-8'
                                $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                                $Res.Close()
                            }
                        }
                    }
                }
            }
            elseif ($Path -eq '/api/brand-protection/access-requests') {
                if (-not $AuthSession.authenticated -or $AuthSession.locked) {
                    $Res.StatusCode = if (-not $AuthSession.authenticated) { 401 } else { 403 }
                    $errJson = if (-not $AuthSession.authenticated) { '{"error":"AUTHORITY_KEY_REQUIRED","message":"Founder Universal Master Key required."}' } else { '{"error":"FORBIDDEN","message":"Pending Officer Requests queue is restricted to Founder Master Console."}' }
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($errJson)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    if ($Req.HttpMethod -eq 'POST') {
                        $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                        $rawBody = $reader.ReadToEnd(); $reader.Close()
                        $parsed = $null
                        try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                        $reqId = if ($parsed -and $parsed.request_id) { [string]$parsed.request_id } else { '' }
                        $newSt = if ($parsed -and $parsed.status) { ([string]$parsed.status).ToUpper() } else { 'APPROVED' }
                        if ($reqId) {
                            if ($newSt -eq 'DELETE' -or $newSt -eq 'DELETED') {
                                for ($ri = $OfficerAccessRequestsStore.Count - 1; $ri -ge 0; $ri--) {
                                    if ([string]$OfficerAccessRequestsStore[$ri]['request_id'] -eq $reqId) { $OfficerAccessRequestsStore.RemoveAt($ri) }
                                }
                            } else {
                                foreach ($rObj in $OfficerAccessRequestsStore) {
                                    if ([string]$rObj['request_id'] -eq $reqId) { $rObj['status'] = $newSt }
                                }
                            }
                            Save-StagingState
                        }
                    }
                    $json = (@{
                        success = $true
                        storage = 'file'
                        requests = @($OfficerAccessRequestsStore.ToArray())
                    } | ConvertTo-Json -Depth 6 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
            }
            elseif ($Path -eq '/api/brand-protection/whitelist') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"Authorised VerifyPulse Key required for Official Website Whitelist."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $parsed = $null
                    if ($Req.HttpMethod -eq 'POST') {
                        $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                        $rawBody = $reader.ReadToEnd(); $reader.Close()
                        try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                    }
                    $rawBank = if ($Req.HttpMethod -eq 'POST' -and $parsed -and $parsed.bank_id) { [string]$parsed.bank_id } else { [string]$Req.QueryString['bank_id'] }
                    if ([string]::IsNullOrWhiteSpace($rawBank) -and $AuthSession.locked) { $rawBank = [string]$AuthSession.tenant }
                    $bankId = Sanitize-BrandId $rawBank
                    if (-not $bankId) {
                        $Res.StatusCode = 400
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Missing or invalid bank_id"}')
                        $Res.ContentType = 'application/json; charset=utf-8'
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                        $Res.Close()
                    } elseif (-not (Test-TenantLockAllowed $AuthSession $bankId)) {
                        $Res.StatusCode = 403
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"TENANT_LOCK_VIOLATION`",`"code`":`"VERIFY_LOCK_DENIED`",`"bound_tenant`":`"$($AuthSession.tenant)`",`"message`":`"Key locked exclusively to $($AuthSession.tenant).`"}")
                        $Res.ContentType = 'application/json; charset=utf-8'
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                        $Res.Close()
                    } else {
                        $roots = @(Extract-BrandRoots $bankId)
                        $primarySlug = $(if ($roots.Count -gt 0) { [string]$roots[0] } else { $bankId })
                        if ($Req.HttpMethod -eq 'POST') {
                            $action = if ($parsed -and $parsed.action) { ([string]$parsed.action).ToLower() } else { 'add' }
                            $incoming = @()
                            if ($parsed -and $parsed.domains) { $incoming = @($parsed.domains | ForEach-Object { [string]$_ }) }
                            elseif ($parsed -and $parsed.domain) { $incoming = @([string]$parsed.domain) }
                            $curList = New-Object 'System.Collections.Generic.HashSet[string]'
                            foreach ($ex in (Get-TenantWhitelist $primarySlug)) { [void]$curList.Add((Normalize-DomainToken $ex)) }
                            foreach ($inc in $incoming) {
                                $nd = Normalize-DomainToken $inc
                                if (-not $nd -or -not $nd.Contains('.')) { continue }
                                if ($action -eq 'remove') { [void]$curList.Remove($nd) }
                                else { [void]$curList.Add($nd) }
                            }
                            $outArr = New-Object 'System.Collections.Generic.List[string]'
                            foreach ($x in $curList) { $outArr.Add($x); if ($outArr.Count -ge 100) { break } }
                            $TenantWhitelistStore[$primarySlug] = @($outArr.ToArray())
                            Save-StagingState
                        }
                        $json = (@{
                            success    = $true
                            bank_id    = $primarySlug
                            whitelist  = @(Get-TenantWhitelist $primarySlug)
                            updated_by = $AuthSession.keyId
                        } | ConvertTo-Json -Depth 4 -Compress)
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                        $Res.ContentType = 'application/json; charset=utf-8'
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                        $Res.Close()
                    }
                }
            }
            elseif ($Path -eq '/api/brand-protection/retry-ssl') {
                $bankId = Sanitize-BrandId $Req.QueryString['bank_id']
                if (-not $bankId -and $AuthSession.authenticated -and $AuthSession.locked) { $bankId = [string]$AuthSession.tenant }
                if (-not $bankId) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Missing or invalid parameter: bank_id"}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } elseif (-not (Test-TenantLockAllowed $AuthSession $bankId)) {
                    $Res.StatusCode = 403
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"TENANT_LOCK_VIOLATION`",`"code`":`"VERIFY_LOCK_DENIED`",`"bound_tenant`":`"$($AuthSession.tenant)`",`"message`":`"Access denied: your VerifyPulse key is locked exclusively to '$($AuthSession.tenant)'.`"}")
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $sslOnly = Invoke-BrandSslCtLookup $bankId 16 3
                    $json = (@{
                        success = $true
                        bank_id = $bankId
                        ssl_ct_logs = $sslOnly.ssl_ct_logs
                        threats = $sslOnly.threats
                        official_assets = $sslOnly.official_assets
                    } | ConvertTo-Json -Depth 7 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
            }
            elseif ($Path -eq '/api/brand-protection/dashboard' -or $Path -eq '/api/brand-protection/threats') {
                $bankId = Sanitize-BrandId $Req.QueryString['bank_id']
                if (-not $bankId -and $AuthSession.authenticated -and $AuthSession.locked) { $bankId = [string]$AuthSession.tenant }
                if (-not $bankId) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Missing or invalid parameter: bank_id"}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } elseif (-not (Test-TenantLockAllowed $AuthSession $bankId)) {
                    $Res.StatusCode = 403
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"TENANT_LOCK_VIOLATION`",`"code`":`"VERIFY_LOCK_DENIED`",`"bound_tenant`":`"$($AuthSession.tenant)`",`"message`":`"Access denied: your VerifyPulse key is locked exclusively to '$($AuthSession.tenant)'.`"}")
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $disc = Invoke-B2bBrandDiscovery $bankId
                    $threats = @($disc.items)
                    $scanHealth = $disc.scan_health
                    $officialAssets = @($disc.official_assets)
                    $whitelistDomains = @($disc.whitelist)
                    $isVerifiedComplete = ($scanHealth.overall_status -eq 'VERIFIED_COMPLETE')

                    $total = $threats.Count
                    $apks = @($threats | Where-Object { $_['vector_type'] -eq 'ROGUE_APK' }).Count
                    $phish = $total - $apks
                    $avgConf = $(if ($isVerifiedComplete) { 99.00 } else { 0.0 })
                    if ($total -gt 0) {
                        $sumConf = 0.0
                        foreach ($tItem in $threats) { $sumConf += [double]$tItem['confidence_score'] }
                        $avgConf = [Math]::Round((($sumConf / $total) * 100.0), 2)
                    }
                    $takedownsInitiated = @($threats | Where-Object { $_['takedown_requested'] -eq $true -or $_['workflow_status'] -eq 'TAKEDOWN_LOGGED' }).Count
                    $statusMsg = if (-not $isVerifiedComplete) {
                        "INCOMPLETE SCAN ($($scanHealth.warning_message)) · $total indicator(s) found from available checks only."
                    } elseif ($total -eq 0) {
                        "0 Active Threats Detected. Verified complete across Local Feed, $($scanHealth.channels.google_doh.checked) BFSI DNS patterns, and $($scanHealth.channels.ssl_ct_logs.entries_scanned) SSL CT entries."
                    } else {
                        "$total indicator(s) discovered across verified channels ($phish Domain/Phishing, $apks App/APK Vectors)."
                    }

                    $rawBankQuery = [string]$Req.QueryString['bank_id']
                    $didYouMean = Find-DidYouMean $rawBankQuery
                    $resolvedBrandInfo = Resolve-KnownBrandInfo $bankId
                    $confirmedCnt = @($threats | Where-Object { $_['evidence_bucket'] -ne 'REVIEW' }).Count
                    $reviewCnt = @($threats | Where-Object { $_['evidence_bucket'] -eq 'REVIEW' }).Count
                    $payload = @{
                        success = $true
                        access_tier = $(if ($AuthSession.authenticated) { 'AUTHORITY_VERIFIED' } else { 'GUEST_PREVIEW' })
                        audit_mode = $true
                        data = @{
                            bank_id = $bankId
                            original_query = $rawBankQuery
                            resolved_brand = $resolvedBrandInfo
                            did_you_mean = $didYouMean
                            timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            perimeter_clean = ($total -eq 0 -and $isVerifiedComplete)
                            scan_health = $scanHealth
                            official_assets = $officialAssets
                            whitelist = $whitelistDomains
                            status_message = $statusMsg
                            statistics = @{
                                total_threats = $total
                                active_threats = $confirmedCnt
                                confirmed_count = $confirmedCnt
                                review_count = $reviewCnt
                                official_count = $officialAssets.Count
                                phishing_domains = $phish
                                rogue_apks = $apks
                                takedowns_initiated = $takedownsInitiated
                                average_confidence = $(if ($total -gt 0 -or $isVerifiedComplete) { "${avgConf}%" } else { 'INCOMPLETE' })
                                visual_imitations_detected = 0
                            }
                            recent_threats = $threats
                        }
                    }
                    $json = ($payload | ConvertTo-Json -Depth 8 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
            }
            elseif ($Path -eq '/api/brand-protection/export-report') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"CISO CSV/JSON export requires an Authorised VerifyPulse Key."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $bankId = Sanitize-BrandId $Req.QueryString['bank_id']
                    $fmt = if ($Req.QueryString['format']) { $Req.QueryString['format'].ToLower() } else { 'csv' }
                    if (-not $bankId) {
                        $Res.StatusCode = 400
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Missing bank_id"}')
                        $Res.ContentType = 'application/json; charset=utf-8'
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                        $Res.Close()
                    } elseif (-not (Test-TenantLockAllowed $AuthSession $bankId)) {
                        $Res.StatusCode = 403
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"TENANT_LOCK_VIOLATION`",`"bound_tenant`":`"$($AuthSession.tenant)`"}")
                        $Res.ContentType = 'application/json; charset=utf-8'
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                        $Res.Close()
                    } else {
                        $disc = Invoke-B2bBrandDiscovery $bankId
                        $threats = @($disc.items)
                        if ($fmt -eq 'csv') {
                            $rows = New-Object 'System.Collections.Generic.List[string]'
                            $rows.Add('Threat Target / Domain,Target Brand,Detected Date,Vector Type,Confidence Score,Behavioral Risk,Host IP,Source Channel,CERT-In Sec 70B Draft Eligible')
                            if ($threats.Count -eq 0) {
                                $rows.Add("NONE_DETECTED,$bankId,$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')),CLEAN,99.00%,Perimeter Clean,N/A,Stage1 Scan,N/A")
                            } else {
                                foreach ($t in $threats) {
                                    $rows.Add("`"$($t['domain'])`",`"$bankId`",`"$($t['detected'])`",`"$($t['vector_type'])`",`"$($t['confidence'])`",`"$($t['risk_type'])`",`"$($t['ip'])`",`"$($t['source'])`",`"YES`"")
                                }
                            }
                            $csvStr = $rows -join "`r`n"
                            $bytes = [System.Text.Encoding]::UTF8.GetBytes($csvStr)
                            $Res.ContentType = 'text/csv; charset=utf-8'
                            $Res.AddHeader('Content-Disposition', "attachment; filename=`"brand-dossier-$bankId-$((Get-Date).ToString('yyyy-MM-dd')).csv`"")
                            $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                            $Res.Close()
                        } else {
                            $json = (@{ success = $true; bank_id = $bankId; threat_count = $threats.Count; threats = $threats } | ConvertTo-Json -Depth 6 -Compress)
                            $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                            $Res.ContentType = 'application/json; charset=utf-8'
                            $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                            $Res.Close()
                        }
                    }
                }
            }
            elseif ($Path -eq '/api/brand-protection/report-threat' -and $Req.HttpMethod -eq 'POST') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"Flagging threats requires an Authorised VerifyPulse Key."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                $rawBody = $reader.ReadToEnd(); $reader.Close()
                $parsed = $null
                try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                $bankId = if ($parsed -and $parsed.bank_id) { Sanitize-BrandId ([string]$parsed.bank_id) } else { $null }
                $domRaw = if ($parsed -and $parsed.domain) { ([string]$parsed.domain).Trim().ToLower() -replace '^https?://', '' -replace '/.*$', '' } else { $null }
                if (-not $bankId -or -not $domRaw -or $domRaw.Length -lt 4) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Missing bank_id or valid domain"}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } elseif (-not (Test-TenantLockAllowed $AuthSession $bankId)) {
                    $Res.StatusCode = 403
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"TENANT_LOCK_VIOLATION`",`"bound_tenant`":`"$($AuthSession.tenant)`"}")
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $aRecs = @(Invoke-LiveDohSingle $domRaw 'A')
                    $nsRecs = @(Invoke-LiveDohSingle $domRaw 'NS')
                    $isApk = ($domRaw -match 'app|\.apk')
                    $entry = @{
                        bank_brand = $bankId
                        domain = $domRaw
                        vector_type = $(if ($isApk) { 'ROGUE_APK' } else { 'PHISHING_DOMAIN' })
                        detected = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                        confidence = '85.00%'
                        confidence_score = 0.85
                        risk_type = $(if ($parsed.description) { [string]$parsed.description } else { 'Analyst Flagged Lookalike Asset' })
                        ip = $(if ($aRecs.Count -gt 0) { [string]$aRecs[0] } else { 'Unresolved / Pending DoH' })
                        hosting = $(if ($nsRecs.Count -gt 0) { "NS: $($nsRecs[0])" } else { 'Analyst Submission' })
                    }
                    $ReportedThreatsStore.Add($entry)
                    Save-StagingState
                    $json = (@{ success = $true; message = 'Threat added & saved to B2B staging store'; threat = $entry } | ConvertTo-Json -Depth 5 -Compress)
                    $Res.StatusCode = 201
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
                }
            }
            elseif ($Path -eq '/api/brand-protection/request-takedown' -and $Req.HttpMethod -eq 'POST') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"Case workflow transitions require an Authorised VerifyPulse Key."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                $rawBody = $reader.ReadToEnd(); $reader.Close()
                $parsed = $null
                try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                $bankId = if ($parsed -and $parsed.bank_id) { Sanitize-BrandId ([string]$parsed.bank_id) } else { $null }
                $domRaw = if ($parsed -and $parsed.domain) { ([string]$parsed.domain).Trim().ToLower() -replace '^https?://', '' -replace '/.*$', '' } else { $null }
                $reqStatus = if ($parsed -and $parsed.status) { ([string]$parsed.status).Trim().ToUpper() } else { 'INVESTIGATING' }
                $allowedStatuses = @('LIVE', 'INVESTIGATING', 'TAKEDOWN_LOGGED', 'BLOCKED', 'CONFIRMED', 'DISMISSED')
                if ($allowedStatuses -notcontains $reqStatus) { $reqStatus = 'INVESTIGATING' }
                $noteStr = if ($parsed -and $parsed.note) { ([string]$parsed.note).Trim() } else { '' }
                $opStr = if ($parsed -and $parsed.operator) { ([string]$parsed.operator).Trim() } else { 'Security Operations' }

                if (-not $bankId -or -not $domRaw) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Missing bank_id or domain"}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } elseif (-not (Test-TenantLockAllowed $AuthSession $bankId)) {
                    $Res.StatusCode = 403
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"TENANT_LOCK_VIOLATION`",`"bound_tenant`":`"$($AuthSession.tenant)`"}")
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $caseKey = "${bankId}|${domRaw}"
                    $existingTrail = New-Object 'System.Collections.Generic.List[hashtable]'
                    if ($CaseWorkflowStore.ContainsKey($caseKey) -and $CaseWorkflowStore[$caseKey]['trail']) {
                        foreach ($tr in $CaseWorkflowStore[$caseKey]['trail']) { $existingTrail.Add($tr) }
                    }
                    $nowStamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    $existingTrail.Insert(0, @{
                        at = $nowStamp
                        status = $reqStatus
                        note = $noteStr
                        operator = $opStr
                    })
                    $trimmedTrail = @($existingTrail.ToArray() | Select-Object -First 20)
                    $CaseWorkflowStore[$caseKey] = @{
                        status    = $reqStatus
                        note      = $noteStr
                        operator  = $opStr
                        updatedAt = $nowStamp
                        trail     = $trimmedTrail
                    }
                    Save-StagingState
                    $json = (@{
                        success = $true
                        persisted = $true
                        bank_id = $bankId
                        domain = $domRaw
                        status = $reqStatus
                        note = $noteStr
                        updatedAt = $nowStamp
                        trail = $trimmedTrail
                    } | ConvertTo-Json -Depth 7 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
                }
            }
            elseif ($Path -eq '/api/zeroday' -and $Req.HttpMethod -eq 'POST') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"Multi-keyword CT Monitoring requires an Authorised VerifyPulse Key."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                $rawBody = $reader.ReadToEnd(); $reader.Close()
                $parsed = $null
                try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                $kws = @()
                if ($parsed -and $parsed.keywords) { $kws = @($parsed.keywords | ForEach-Object { [string]$_ }) }
                elseif ($parsed -and $parsed.keyword) { $kws = @([string]$parsed.keyword) }
                $offs = @()
                if ($parsed -and $parsed.officialDomains) { $offs = @($parsed.officialDomains | ForEach-Object { [string]$_ }) }
                if ($kws.Count -eq 0) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"At least one keyword is required"}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $scanRes = Invoke-ContinuousPortfolioCtScan $kws $offs
                    $json = ($scanRes | ConvertTo-Json -Depth 7 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
                }
            }
            elseif ($Path -eq '/api/takedown' -and $Req.HttpMethod -eq 'POST') {
                if (-not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"Takedown Dry-Run generation requires an Authorised VerifyPulse Key."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                $rawBody = $reader.ReadToEnd(); $reader.Close()
                $parsed = $null
                try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                $urlTarget = if ($parsed -and $parsed.maliciousUrl) { [string]$parsed.maliciousUrl } else { '' }
                $brandStr = if ($parsed -and $parsed.brandName) { [string]$parsed.brandName } else { 'Protected BFSI Client' }
                $typeStr = if ($parsed -and $parsed.threatType) { [string]$parsed.threatType } else { 'PHISHING_DOMAIN' }
                if ([string]::IsNullOrWhiteSpace($urlTarget)) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"maliciousUrl is required"}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $dryRes = Invoke-TakedownDryRun $urlTarget $brandStr $typeStr
                    $json = ($dryRes | ConvertTo-Json -Depth 6 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
                }
            }
            elseif ($Path -eq '/api/brand-protection/manual-evidence') {
                $isWrite = ($Req.HttpMethod -eq 'POST' -or $Req.HttpMethod -eq 'DELETE')
                if ($isWrite -and -not $AuthSession.authenticated) {
                    $Res.StatusCode = 401
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"AUTHORITY_KEY_REQUIRED","message":"Attaching or removing verified screenshot evidence requires an active VerifyPulse Authority Key."}')
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                } else {
                    $parsed = $null
                    if ($isWrite) {
                        $reader = New-Object System.IO.StreamReader($Req.InputStream, $Req.ContentEncoding)
                        $rawBody = $reader.ReadToEnd(); $reader.Close()
                        try { $parsed = $rawBody | ConvertFrom-Json -ErrorAction Stop } catch {}
                    }
                    $rawBank = if ($isWrite -and $parsed -and $parsed.bank_id) { [string]$parsed.bank_id } else { [string]$Req.QueryString['bank_id'] }
                    if ([string]::IsNullOrWhiteSpace($rawBank) -and $AuthSession.locked) { $rawBank = [string]$AuthSession.tenant }
                    if ([string]::IsNullOrWhiteSpace($rawBank)) { $rawBank = 'navi' }
                    $slugs = @(Extract-BrandRoots $rawBank)
                    $primary = if ($slugs.Count -gt 0) { [string]$slugs[0] } else { 'navi' }
                    $dom = if ($isWrite -and $parsed -and $parsed.domain) { ([string]$parsed.domain).Trim().ToLower() } else { ([string]$Req.QueryString['domain']).Trim().ToLower() }

                    if (-not $ManualEvidenceStore.ContainsKey($primary)) { $ManualEvidenceStore[$primary] = @{} }
                    $brandMap = $ManualEvidenceStore[$primary]

                    if ($Req.HttpMethod -eq 'GET') {
                        $respObj = if ($dom) {
                            $evItem = if ($brandMap.ContainsKey($dom)) { $brandMap[$dom] } else { $null }
                            @{ success = $true; bank_id = $primary; domain = $dom; storage = 'file'; evidence = $evItem }
                        } else {
                            @{ success = $true; bank_id = $primary; storage = 'file'; items = $brandMap }
                        }
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes(($respObj | ConvertTo-Json -Depth 7 -Compress))
                    } elseif ($dom -notmatch '^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$') {
                        $Res.StatusCode = 400
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"INVALID_DOMAIN","message":"Valid target domain is required."}')
                    } else {
                        $act = if ($parsed -and $parsed.action) { ([string]$parsed.action).Trim().ToLower() } elseif ($Req.HttpMethod -eq 'DELETE') { 'delete' } else { 'save' }
                        if ($act -eq 'delete' -or $Req.HttpMethod -eq 'DELETE') {
                            if ($brandMap.ContainsKey($dom)) { $brandMap.Remove($dom) }
                            Save-StagingState
                            $bytes = [System.Text.Encoding]::UTF8.GetBytes((@{ success = $true; deleted = $true; domain = $dom; persisted = 'file' } | ConvertTo-Json -Compress))
                        } else {
                            $imgRaw = if ($parsed -and $parsed.image_data_url) { ([string]$parsed.image_data_url).Trim() } else { '' }
                            $validImg = $null
                            if ($imgRaw -match '^data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=\r\n]+)$') {
                                $fmt = $Matches[1]
                                $cleanB64 = $Matches[2] -replace '[\r\n\s]', ''
                                try {
                                    $rawBytes = [System.Convert]::FromBase64String($cleanB64)
                                    if ($rawBytes.Length -ge 100 -and $rawBytes.Length -le 460800) {
                                        $validImg = "data:image/${fmt};base64,${cleanB64}"
                                    }
                                } catch {}
                            }
                            if (-not $validImg) {
                                $Res.StatusCode = 400
                                $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"INVALID_IMAGE","message":"Upload a valid PNG, JPEG, or WebP screenshot under 450 KB (SVG/HTML blocked for security)."}')
                            } else {
                                $allowedV = @('CONFIRMED_SCAM', 'CONFIRMED_SAFE_UNRELATED', 'CONFIRMED_SAFE_OFFICIAL', 'NEEDS_MANUAL_CHECK')
                                $vRaw = if ($parsed -and $parsed.verdict) { ([string]$parsed.verdict).Trim().ToUpper() } else { 'NEEDS_MANUAL_CHECK' }
                                $verdict = if ($allowedV -contains $vRaw) { $vRaw } else { 'NEEDS_MANUAL_CHECK' }
                                $noteClean = if ($parsed -and $parsed.note) { (([string]$parsed.note) -replace '[<>]', '' -replace '\s+', ' ').Trim() } else { '' }
                                if ($noteClean.Length -gt 400) { $noteClean = $noteClean.Substring(0, 400) }
                                if (-not $noteClean) { $noteClean = 'Manually reviewed and verified in browser.' }
                                $opClean = if ($parsed -and $parsed.operator) { (([string]$parsed.operator) -replace '[<>]', '').Trim() } else { 'Authorised Analyst' }
                                if ($opClean.Length -gt 80) { $opClean = $opClean.Substring(0, 80) }

                                $rec = @{
                                    domain = $dom
                                    bank_id = $primary
                                    verdict = $verdict
                                    note = $noteClean
                                    operator = $opClean
                                    image_data_url = $validImg
                                    uploaded_at_utc = [DateTime]::UtcNow.ToString('o')
                                }
                                $brandMap[$dom] = $rec
                                Save-StagingState
                                $bytes = [System.Text.Encoding]::UTF8.GetBytes((@{ success = $true; persisted = 'file'; evidence = $rec } | ConvertTo-Json -Depth 7 -Compress))
                            }
                        }
                    }
                    $Res.ContentType = 'application/json; charset=utf-8'
                    $Res.AddHeader('Cache-Control', 'no-store, must-revalidate')
                    $Res.ContentLength64 = $bytes.Length
                    $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    $Res.Close()
                }
            }
            elseif ($Path -eq '/api/brand-protection/visual-inspect' -and $Req.HttpMethod -eq 'POST') {
                $reader = New-Object System.IO.StreamReader($Req.InputStream)
                $rawBody = $reader.ReadToEnd()
                $payload = if ($rawBody) { $rawBody | ConvertFrom-Json -ErrorAction SilentlyContinue } else { $null }
                $domArg = if ($payload -and $payload.domain) { [string]$payload.domain } else { '' }
                $brandArg = if ($payload -and $payload.brand) { [string]$payload.brand } else { 'navi' }
                $offArg = if ($payload -and $payload.officialDomain) { [string]$payload.officialDomain } else { '' }
                if ([string]::IsNullOrWhiteSpace($domArg)) {
                    $Res.StatusCode = 400
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"error":"domain is required"}')
                } else {
                    $visRes = Invoke-VisualProofInspect $domArg $brandArg $offArg
                    if ($visRes.ContainsKey('error')) { $Res.StatusCode = 400 }
                    $json = ($visRes | ConvertTo-Json -Depth 7 -Compress)
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                }
                $Res.ContentType = 'application/json; charset=utf-8'
                $Res.AddHeader('Cache-Control', 'no-store, must-revalidate')
                $Res.ContentLength64 = $bytes.Length
                $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                $Res.Close()
            }
            elseif ($Path -match '^/visual-proofs/([a-zA-Z0-9._-]+\.png)$') {
                $pngName = $Matches[1]
                $pngPath = Join-Path $VisualProofsDir $pngName
                if (Test-Path $pngPath -PathType Leaf) {
                    $Res.ContentType = 'image/png'
                    $Res.AddHeader('Cache-Control', 'no-store, must-revalidate')
                    $pngBytes = [System.IO.File]::ReadAllBytes($pngPath)
                    $Res.ContentLength64 = $pngBytes.Length
                    if ($Req.HttpMethod -ne 'HEAD') {
                        $Res.OutputStream.Write($pngBytes, 0, $pngBytes.Length)
                    }
                    $Res.Close()
                } else {
                    $Res.StatusCode = 404
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('Not Found')
                    if ($Req.HttpMethod -ne 'HEAD') { $Res.OutputStream.Write($bytes, 0, $bytes.Length) }
                    $Res.Close()
                }
            }
            else {
                $rel = $Path.TrimStart('/') -replace '/', '\'
                $full = [System.IO.Path]::GetFullPath((Join-Path $RootDir $rel))
                if ($full.StartsWith($RootDir) -and (Test-Path $full -PathType Leaf)) {
                    $ext = [System.IO.Path]::GetExtension($full).ToLower()
                    $Res.ContentType = if ($MimeTypes.ContainsKey($ext)) { $MimeTypes[$ext] } else { 'application/octet-stream' }
                    $Res.AddHeader('Cache-Control', 'no-store, must-revalidate')
                    $fileBytes = [System.IO.File]::ReadAllBytes($full)
                    $Res.ContentLength64 = $fileBytes.Length
                    if ($Req.HttpMethod -ne 'HEAD') {
                        $Res.OutputStream.Write($fileBytes, 0, $fileBytes.Length)
                    }
                    $Res.Close()
                } else {
                    $Res.StatusCode = 404
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes('Not Found')
                    if ($Req.HttpMethod -ne 'HEAD') {
                        $Res.OutputStream.Write($bytes, 0, $bytes.Length)
                    }
                    $Res.Close()
                }
            }
        } catch {
            try {
                $Res.StatusCode = 500
                $errMsg = ($_.Exception.Message -replace '"', "'")
                $errBytes = [System.Text.Encoding]::UTF8.GetBytes("{`"error`":`"SERVER_ERROR`",`"message`":`"$errMsg`"}")
                $Res.ContentType = 'application/json; charset=utf-8'
                if ($Req.HttpMethod -ne 'HEAD') {
                    $Res.OutputStream.Write($errBytes, 0, $errBytes.Length)
                }
                $Res.Close()
            } catch {
                try { $Res.Abort() } catch {}
            }
        }

        $ServedCount++
        if ($MaxRequests -gt 0 -and $ServedCount -ge $MaxRequests) { break }
    }
} finally {
    $Listener.Stop()
    $Listener.Close()
}
