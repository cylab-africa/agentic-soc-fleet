# model.psm1 - model backends with tool calling for the Windows node loop.
#
# A PowerShell port of the tool-calling adapters in the SIEM AI investigator
# (siem-investigator/siem_common.py): one request per step (system prompt +
# user prompt + tool declarations), the same backends and setting names
# (LLM_BACKEND, LLM_URL, LLM_MODEL, LLM_API_KEY, LLM_CA_CERT, LLM_TIMEOUT,
# LLM_MAX_TOKENS, OLLAMA_NUM_CTX), and the same recovery of tool calls a model
# wrote into its reply text.

Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1')

$script:Backends = @{
  # backend = default URL, needs an API key, default model, API dialect
  # The 'openai-compat' dialect posts to {LLM_URL}/chat/completions with a
  # Bearer key and max_tokens - the wire format every cloud below accepts.
  # Cloud providers have no safe default model: set LLM_MODEL. Override LLM_URL
  # for a region or a China/global endpoint (Qwen, Moonshot), or for Bedrock.
  ollama     = @('http://localhost:11434', $false, 'gemma4:31b', 'ollama')
  litellm    = @('', $true, '', 'litellm')
  anthropic  = @('https://api.anthropic.com', $true, '', 'anthropic')
  openai     = @('https://api.openai.com/v1', $true, '', 'openai')
  gemini     = @('https://generativelanguage.googleapis.com/v1beta', $true, '', 'gemini')
  # OpenAI-compatible clouds.
  xai        = @('https://api.x.ai/v1', $true, '', 'openai-compat')
  grok       = @('https://api.x.ai/v1', $true, '', 'openai-compat')          # alias of xai
  deepseek   = @('https://api.deepseek.com/v1', $true, '', 'openai-compat')
  moonshot   = @('https://api.moonshot.ai/v1', $true, '', 'openai-compat')
  kimi       = @('https://api.moonshot.ai/v1', $true, '', 'openai-compat')   # alias of moonshot
  mistral    = @('https://api.mistral.ai/v1', $true, '', 'openai-compat')
  qwen       = @('https://dashscope-intl.aliyuncs.com/compatible-mode/v1', $true, '', 'openai-compat')
  groq       = @('https://api.groq.com/openai/v1', $true, '', 'openai-compat')
  openrouter = @('https://openrouter.ai/api/v1', $true, '', 'openai-compat')
  together   = @('https://api.together.xyz/v1', $true, '', 'openai-compat')
  fireworks  = @('https://api.fireworks.ai/inference/v1', $true, '', 'openai-compat')
  # Amazon Bedrock's OpenAI-compatible endpoint (Bedrock API key as Bearer),
  # for Amazon Ergo and the other Bedrock models. Region-scoped, so LLM_URL is
  # required, e.g. https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1.
  # Ergo is served only through cross-Region inference profiles: set
  # LLM_MODEL to us.amazon.ergo-1.0 or global.amazon.ergo-1.0.
  bedrock    = @('', $true, '', 'openai-compat')
  # The orchestrator's model relay (v0.3.4): model calls go to the poll
  # server's /model route over the node's mutual-TLS channel, and the
  # orchestrator holds the provider key. The URL comes from poll_url.
  fleet      = @('', $false, 'orchestrator', 'fleet')
}

# Set once an OpenAI-compatible provider has rejected a forced tool call, so
# later steps do not spend a failing request on it.
$script:ForcedChoiceRejected = $false

function Get-FleetModelSettings {
  # Resolves the per-node model settings and checks them. The API key is read
  # from %ProgramData%\agentic-fleet\secrets\llm-api.key, never from node.json.
  param([Parameter(Mandatory)]$Config)
  $backend = ([string]$Config.LLM_BACKEND).Trim().ToLowerInvariant()
  if (-not $backend) { $backend = 'ollama' }
  if (-not $script:Backends.ContainsKey($backend)) {
    throw "Unknown LLM_BACKEND '$backend': use $(($script:Backends.Keys | Sort-Object) -join ', ')"
  }
  $def = $script:Backends[$backend]
  $url = ([string]$Config.LLM_URL).Trim().TrimEnd('/')
  if (-not $url) { $url = $def[0] }
  if (-not $url -and $def[3] -eq 'fleet') { $url = ([string]$Config.poll_url).Trim() -replace '/poll/?$', '/model' }
  $model = ([string]$Config.LLM_MODEL).Trim()
  if (-not $model) { $model = $def[2] }
  $key = if ($def[3] -eq 'fleet') { $null } else { Get-FleetSecret 'llm-api.key' }
  $missing = @()
  if (-not $url) { $missing += $(if ($def[3] -eq 'fleet') { 'poll_url (https://<orchestrator>:8773/poll)' } else { 'LLM_URL' }) }
  if ($def[1] -and -not $key) { $missing += 'LLM_API_KEY (secrets\llm-api.key)' }
  if (-not $model) { $missing += 'LLM_MODEL' }
  if ($missing) { throw "LLM_BACKEND=$backend but these settings are missing: $($missing -join ', ')" }
  Assert-FleetUrl -Name 'LLM_URL' -Url $url -What 'prompts (host names, users, command lines) and the API key'
  $timeout = [int]$Config.LLM_TIMEOUT
  if ($timeout -le 0) { $timeout = if ($backend -eq 'ollama') { 900 } else { 300 } }
  $ca = ([string]$Config.LLM_CA_CERT).Trim()
  # The relay's server certificate chains to the fleet CA, and the node proves
  # itself with its enrolled certificate, as when it polls
  if ($def[3] -eq 'fleet') {
    if ($url -notmatch '/model$') { throw 'LLM_BACKEND=fleet needs poll_url (https://<orchestrator>:8773/poll) or LLM_URL ending in /model' }
    $ca = Join-Path (Get-FleetPaths).Tls 'ca.crt'
  }
  if ($ca -and -not (Test-Path -LiteralPath $ca)) { throw "LLM_CA_CERT file not found: $ca" }
  # Prompt caching (LLM_PROMPT_CACHE): auto marks the stable start of each
  # prompt for Claude models through the anthropic or litellm backends; on
  # always; off never. Same rule as node/model.js and the SIEM AI investigator.
  $pc = ([string]$Config.LLM_PROMPT_CACHE).Trim().ToLowerInvariant()
  $api = [string]$def[3]
  $cache = if ($pc -match '^(1|on|true|yes)$') { $true } elseif ($pc -match '^(0|off|false|no)$') { $false } `
           else { ($api -eq 'anthropic' -or $api -eq 'litellm') -and ($model -match 'claude|anthropic') }
  [pscustomobject]@{
    backend = $backend; api = $api; url = $url; model = $model; key = $key; timeout = $timeout; ca = $ca
    max_tokens = [int]$Config.LLM_MAX_TOKENS; num_ctx = [int]$Config.OLLAMA_NUM_CTX; cache = [bool]($cache -and $api -ne 'fleet')
  }
}

# Message content for a prompt given in parts (stable first): text blocks whose
# stable parts carry a cache mark, or the joined text when caching is off.
function Get-PromptContent([string[]]$Parts, [bool]$Cache) {
  $parts = @($Parts | Where-Object { $_ })
  if (-not $Cache -or $parts.Count -lt 2) { return ($Parts -join '') }
  $out = @()
  for ($i = 0; $i -lt $parts.Count; $i++) {
    $b = [ordered]@{ type = 'text'; text = $parts[$i] }
    if ($i -lt $parts.Count - 1) { $b.cache_control = @{ type = 'ephemeral' } }
    $out += ,$b
  }
  return ,$out
}

function Get-SystemContent([string]$System, [bool]$Cache) {
  if (-not $Cache) { return $System }
  return ,@([ordered]@{ type = 'text'; text = $System; cache_control = @{ type = 'ephemeral' } })
}

# (read, written) prompt-cache tokens from a usage block (Anthropic, LiteLLM or OpenAI form).
function Get-CacheTokens($u) {
  $read = 0; $write = 0
  if ($null -eq $u) { return @(0, 0) }
  if ($u.PSObject.Properties['cache_read_input_tokens']) { $read = [int]$u.cache_read_input_tokens }
  if ($u.PSObject.Properties['cache_creation_input_tokens']) { $write = [int]$u.cache_creation_input_tokens }
  if ($u.PSObject.Properties['prompt_tokens_details'] -and $u.prompt_tokens_details) {
    $d = $u.prompt_tokens_details
    if (-not $read -and $d.PSObject.Properties['cached_tokens']) { $read = [int]$d.cached_tokens }
    if (-not $write -and $d.PSObject.Properties['cache_write_tokens']) { $write = [int]$d.cache_write_tokens }
  }
  return @($read, $write)
}

$script:SchemaKeys = @('type', 'description', 'properties', 'required', 'enum', 'items')

function ConvertTo-FleetHashtable {
  # PSCustomObject trees (from ConvertFrom-Json) to hashtables and arrays.
  param([AllowNull()]$Value)
  if ($null -eq $Value) { return $null }
  if ($Value -is [System.Collections.IDictionary]) {
    $h = [ordered]@{}
    foreach ($k in $Value.Keys) { $h[[string]$k] = ConvertTo-FleetHashtable $Value[$k] }
    return $h
  }
  if ($Value.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') {
    $h = [ordered]@{}
    foreach ($p in $Value.PSObject.Properties) { $h[$p.Name] = ConvertTo-FleetHashtable $p.Value }
    return $h
  }
  if ($Value -is [string]) { return $Value }
  if ($Value -is [System.Collections.IEnumerable]) {
    $list = New-Object System.Collections.ArrayList
    foreach ($v in $Value) { [void]$list.Add((ConvertTo-FleetHashtable $v)) }
    return ,$list.ToArray()
  }
  return $Value
}

function Get-CleanSchema {
  # Only the JSON Schema keys every provider accepts; no empty "required".
  param($Schema)
  if ($Schema -is [System.Collections.IDictionary]) {
    $out = [ordered]@{}
    foreach ($k in $Schema.Keys) {
      if ($script:SchemaKeys -notcontains $k) { continue }
      $v = $Schema[$k]
      if ($k -eq 'properties') {
        $p = [ordered]@{}
        foreach ($n in $v.Keys) { $p[$n] = Get-CleanSchema $v[$n] }
        $out[$k] = $p
      } elseif ($k -eq 'items') { $out[$k] = Get-CleanSchema $v }
      elseif ($k -eq 'required' -and @($v).Count -eq 0) { continue }
      else { $out[$k] = $v }
    }
    return $out
  }
  return $Schema
}

function ConvertTo-FleetArgs {
  # Tool-call arguments: an object, or a JSON string some providers send.
  param([AllowNull()]$Raw)
  if ($null -eq $Raw) { return [ordered]@{} }
  if ($Raw -is [string]) {
    if (-not $Raw.Trim()) { return [ordered]@{} }
    try { $o = ConvertFrom-FleetJson $Raw } catch { return [ordered]@{ _invalid = $Raw } }
    $h = ConvertTo-FleetHashtable $o
    if ($h -is [System.Collections.IDictionary]) { return $h }
    return [ordered]@{ _invalid = $Raw }
  }
  $h = ConvertTo-FleetHashtable $Raw
  if ($h -is [System.Collections.IDictionary]) { return $h }
  return [ordered]@{ _invalid = [string]$Raw }
}

function Resolve-FleetToolName {
  # Map a returned tool name onto a declared one: some models and proxies add
  # a prefix (functions.x, default_api:x) or change the case.
  param([string]$Name, [string[]]$Known)
  if ($Known -contains $Name) { return $Name }
  $bare = ([regex]::Split([string]$Name, '[.:/]') | Select-Object -Last 1).Trim()
  foreach ($k in $Known) { if ($k -ieq $bare) { return $k } }
  return $Name
}

function Get-CallsFromText {
  # Tool calls written as JSON in the reply text instead of the provider's
  # tool-call field.
  param([string]$Text, [string[]]$Known)
  $calls = @()
  if (-not $Text) { return ,$calls }
  $tries = 0
  for ($i = 0; $i -lt $Text.Length -and $tries -lt 40; $i++) {
    $ch = $Text[$i]
    if ($ch -ne '{' -and $ch -ne '[') { continue }
    $close = if ($ch -eq '{') { '}' } else { ']' }
    $v = $null       # nothing parsed yet: an unmatched brace never enters the loop below
    $j = $Text.LastIndexOf($close)
    while ($j -gt $i -and $tries -lt 40) {
      $tries++
      try { $v = ConvertFrom-FleetJson $Text.Substring($i, $j - $i + 1); break }
      catch { $v = $null; $j = $Text.LastIndexOf($close, $j - 1) }
    }
    if ($null -eq $v) { continue }
    foreach ($item in @($v)) {
      $h = ConvertTo-FleetHashtable $item
      if (-not ($h -is [System.Collections.IDictionary])) { continue }
      if ($h.Contains('function') -and $h['function'] -is [System.Collections.IDictionary]) { $h = $h['function'] }
      $n = ''
      foreach ($f in @('name', 'tool')) { if ($h.Contains($f) -and $h[$f]) { $n = [string]$h[$f]; break } }
      $n = Resolve-FleetToolName $n $Known
      $a = $null
      foreach ($f in @('arguments', 'args', 'parameters')) { if ($h.Contains($f)) { $a = $h[$f]; break } }
      if ($Known -contains $n) { $calls += ,([ordered]@{ name = $n; args = (ConvertTo-FleetArgs $a) }) }
    }
    if ($calls.Count) { break }
  }
  return ,$calls
}

function Invoke-ModelPost {
  param($S, [string]$Url, [hashtable]$Headers, $Body)
  $p = @{ Url = $Url; Body = (ConvertTo-FleetJson $Body); Headers = $Headers; TimeoutSec = $S.timeout }
  if ($S.ca) { $p.CaFile = $S.ca }
  if ($S.api -eq 'fleet') { $p.ClientCertificate = Get-FleetClientCertificate }
  $r = Invoke-FleetHttp @p
  if ($r.Status -ge 400) {
    $t = [string]$r.Body
    if ($t.Length -gt 500) { $t = $t.Substring(0, 500) }
    $hint = ''
    if ($r.Status -eq 400 -and $t -match 'max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens') {
      $hint = " (LLM_MAX_TOKENS=$($S.max_tokens) may exceed this model's output limit)"
    }
    throw "model endpoint returned HTTP $($r.Status)${hint}: $t"
  }
  return (ConvertFrom-FleetJson $r.Body)
}

function Get-OpenAiTools($Tools) {
  @($Tools | ForEach-Object { [ordered]@{ type = 'function'; function = [ordered]@{
    name = $_.name; description = $_.description; parameters = (Get-CleanSchema $_.parameters) } } })
}

function Invoke-FleetModel {
  # One tool-calling request. Returns @{ calls = @(@{name; args}); text; tokens;
  # cache_read; cache_write }. UserParts, when given, is the user prompt in
  # parts, stable first (User is then their joined text).
  param([Parameter(Mandatory)]$Settings, [Parameter(Mandatory)][string]$System,
        [Parameter(Mandatory)][string]$User, [Parameter(Mandatory)][object[]]$Tools, [bool]$Force = $true,
        [string[]]$UserParts = $null)
  $S = $Settings
  $calls = @(); $text = ''; $tokens = 0; $cacheRead = 0; $cacheWrite = 0
  if ($S.api -eq 'fleet') {
    # The orchestrator applies its own model settings, prompt caching included
    # Not $user: names ignore case, so that is the [string] $User parameter,
    # which would join the parts back into one string.
    $userBody = if ($null -ne $UserParts) { ,@($UserParts) } else { $User }
    $d = Invoke-ModelPost $S $S.url @{} ([ordered]@{ system = $System; user = $userBody
      tools = @($Tools | ForEach-Object { [ordered]@{ name = $_.name; description = $_.description; parameters = $_.parameters } })
      force = [bool]$Force })
    $known = @($Tools | ForEach-Object { $_.name })
    foreach ($c in @($d.calls)) {
      if ($null -eq $c) { continue }
      $calls += ,([ordered]@{ name = (Resolve-FleetToolName ([string]$c.name) $known); args = (ConvertTo-FleetArgs $c.args) })
    }
    $text = [string]$d.text
    if (-not $calls.Count -and $text) { $calls = Get-CallsFromText $text $known }
    return @{ calls = @($calls); text = $text; tokens = [int]$d.tokens; cache_read = [int]$d.cacheRead; cache_write = [int]$d.cacheWrite }
  }
  $useCache = [bool]$S.cache -and $null -ne $UserParts
  $userContent = if ($useCache) { Get-PromptContent $UserParts $true } else { $User }
  $systemContent = Get-SystemContent $System ([bool]$S.cache)
  switch ($S.api) {
    { $_ -eq 'openai' -or $_ -eq 'litellm' -or $_ -eq 'openai-compat' } {
      # Official OpenAI takes max_completion_tokens; LiteLLM and the
      # OpenAI-compatible clouds take max_tokens. LiteLLM's base URL omits the
      # version, so its path adds /v1; the clouds' base URLs already carry it.
      $url = if ($S.api -eq 'litellm') { "$($S.url)/v1/chat/completions" } else { "$($S.url)/chat/completions" }
      # Some OpenAI-compatible models reject tool_choice "required" (for example
      # DeepSeek and Kimi models in thinking mode return 400): ask again with
      # "auto", which the loop handles like an Ollama reply without calls.
      $compat = $S.api -eq 'openai-compat'
      $forced = $Force -and -not ($compat -and $script:ForcedChoiceRejected)
      $body = [ordered]@{ model = $S.model
        messages = @([ordered]@{ role = 'system'; content = $systemContent }, [ordered]@{ role = 'user'; content = $userContent })
        tools = @(Get-OpenAiTools $Tools); tool_choice = $(if ($forced) { 'required' } else { 'auto' }) }
      if ($S.api -eq 'openai') { $body.max_completion_tokens = $S.max_tokens } else { $body.max_tokens = $S.max_tokens }
      $headers = @{ Authorization = "Bearer $($S.key)" }
      try {
        $d = Invoke-ModelPost $S $url $headers $body
      } catch {
        $msg = [string]$_.Exception.Message
        if (-not ($compat -and $forced -and $msg -match 'HTTP 400' -and $msg -match 'tool_choice|thinking')) { throw }
        $body.tool_choice = 'auto'
        $d = Invoke-ModelPost $S $url $headers $body
        $script:ForcedChoiceRejected = $true
      }
      $m = $d.choices[0].message
      if ($m.PSObject.Properties['tool_calls'] -and $m.tool_calls) {
        foreach ($c in $m.tool_calls) { $calls += ,([ordered]@{ name = [string]$c.function.name; args = (ConvertTo-FleetArgs $c.function.arguments) }) }
      }
      if ($m.PSObject.Properties['content'] -and $m.content) { $text = [string]$m.content }
      if ($d.PSObject.Properties['usage'] -and $d.usage) {
        $tokens = [int]$d.usage.prompt_tokens + [int]$d.usage.completion_tokens
        $cacheRead, $cacheWrite = Get-CacheTokens $d.usage
      }
    }
    'anthropic' {
      $tc = if ($Force) { @{ type = 'any' } } else { @{ type = 'auto' } }
      $body = [ordered]@{ model = $S.model; max_tokens = $S.max_tokens; system = $systemContent
        messages = @([ordered]@{ role = 'user'; content = $userContent })
        tools = @($Tools | ForEach-Object { [ordered]@{ name = $_.name; description = $_.description; input_schema = (Get-CleanSchema $_.parameters) } })
        tool_choice = $tc }
      $d = Invoke-ModelPost $S "$($S.url)/v1/messages" @{ 'x-api-key' = $S.key; 'anthropic-version' = '2023-06-01' } $body
      foreach ($b in @($d.content)) {
        if ($b.type -eq 'tool_use') { $calls += ,([ordered]@{ name = [string]$b.name; args = (ConvertTo-FleetArgs $b.input) }) }
        elseif ($b.type -eq 'text') { $text += [string]$b.text }
      }
      if ($d.stop_reason -eq 'max_tokens' -and -not $calls.Count) { throw 'reply cut off at LLM_MAX_TOKENS' }
      if ($d.PSObject.Properties['usage'] -and $d.usage) {
        $cacheRead, $cacheWrite = Get-CacheTokens $d.usage
        # Anthropic counts cached prompt tokens apart from input_tokens
        $tokens = [int]$d.usage.input_tokens + [int]$d.usage.output_tokens + $cacheRead + $cacheWrite
      }
    }
    'gemini' {
      $body = [ordered]@{
        systemInstruction = @{ parts = @(@{ text = $System }) }
        contents = @([ordered]@{ role = 'user'; parts = @(@{ text = $User }) })
        tools = @(@{ functionDeclarations = @($Tools | ForEach-Object { [ordered]@{ name = $_.name; description = $_.description; parameters = (Get-CleanSchema $_.parameters) } }) })
        toolConfig = @{ functionCallingConfig = @{ mode = $(if ($Force) { 'ANY' } else { 'AUTO' }) } }
        generationConfig = @{ maxOutputTokens = $S.max_tokens } }
      $d = Invoke-ModelPost $S "$($S.url)/models/$($S.model):generateContent" @{ 'x-goog-api-key' = $S.key } $body
      $cand = @($d.candidates)[0]
      foreach ($p in @($cand.content.parts)) {
        if ($p.PSObject.Properties['functionCall']) { $calls += ,([ordered]@{ name = [string]$p.functionCall.name; args = (ConvertTo-FleetArgs $p.functionCall.args) }) }
        elseif ($p.PSObject.Properties['text']) { $text += [string]$p.text }
      }
      if ($cand.finishReason -eq 'MAX_TOKENS' -and -not $calls.Count) { throw 'reply cut off at LLM_MAX_TOKENS' }
      if ($d.PSObject.Properties['usageMetadata'] -and $d.usageMetadata) { $tokens = [int]$d.usageMetadata.totalTokenCount }
    }
    'ollama' {
      # Ollama cannot force a tool call: the prompt asks for one and the loop
      # handles a reply without calls.
      $body = [ordered]@{ model = $S.model; stream = $false
        messages = @([ordered]@{ role = 'system'; content = $System }, [ordered]@{ role = 'user'; content = $User })
        tools = @(Get-OpenAiTools $Tools) }
      if ($S.num_ctx -gt 0) { $body.options = @{ num_ctx = $S.num_ctx } }
      $d = Invoke-ModelPost $S "$($S.url)/api/chat" @{} $body
      $m = $d.message
      if ($m.PSObject.Properties['tool_calls'] -and $m.tool_calls) {
        foreach ($c in $m.tool_calls) { $calls += ,([ordered]@{ name = [string]$c.function.name; args = (ConvertTo-FleetArgs $c.function.arguments) }) }
      }
      if ($m.PSObject.Properties['content'] -and $m.content) { $text = [string]$m.content }
      $tokens = 0
      if ($d.PSObject.Properties['prompt_eval_count']) { $tokens += [int]$d.prompt_eval_count }
      if ($d.PSObject.Properties['eval_count']) { $tokens += [int]$d.eval_count }
    }
  }
  if (-not $tokens) { $tokens = [int](($System.Length + $User.Length + $text.Length) / 4) }
  $known = @($Tools | ForEach-Object { $_.name })
  foreach ($c in $calls) { $c.name = Resolve-FleetToolName $c.name $known }
  if (-not $calls.Count -and $text) { $calls = Get-CallsFromText $text $known }
  return @{ calls = @($calls); text = $text; tokens = $tokens; cache_read = $cacheRead; cache_write = $cacheWrite }
}

Export-ModuleMember -Function Get-FleetModelSettings, Invoke-FleetModel, ConvertTo-FleetHashtable, Get-CleanSchema, Get-CallsFromText, Resolve-FleetToolName
