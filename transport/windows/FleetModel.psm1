# FleetModel.psm1 - model backends with tool calling for the Windows node loop.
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
  # backend = default URL, needs an API key, default model
  ollama    = @('http://localhost:11434', $false, 'gemma4:31b')
  litellm   = @('', $true, '')
  anthropic = @('https://api.anthropic.com', $true, '')
  openai    = @('https://api.openai.com/v1', $true, '')
  gemini    = @('https://generativelanguage.googleapis.com/v1beta', $true, '')
}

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
  $model = ([string]$Config.LLM_MODEL).Trim()
  if (-not $model) { $model = $def[2] }
  $key = Get-FleetSecret 'llm-api.key'
  $missing = @()
  if (-not $url) { $missing += 'LLM_URL' }
  if ($def[1] -and -not $key) { $missing += 'LLM_API_KEY (secrets\llm-api.key)' }
  if (-not $model) { $missing += 'LLM_MODEL' }
  if ($missing) { throw "LLM_BACKEND=$backend but these settings are missing: $($missing -join ', ')" }
  Assert-FleetUrl -Name 'LLM_URL' -Url $url -What 'prompts (host names, users, command lines) and the API key'
  $timeout = [int]$Config.LLM_TIMEOUT
  if ($timeout -le 0) { $timeout = if ($backend -eq 'ollama') { 900 } else { 300 } }
  $ca = ([string]$Config.LLM_CA_CERT).Trim()
  if ($ca -and -not (Test-Path -LiteralPath $ca)) { throw "LLM_CA_CERT file not found: $ca" }
  [pscustomobject]@{
    backend = $backend; url = $url; model = $model; key = $key; timeout = $timeout; ca = $ca
    max_tokens = [int]$Config.LLM_MAX_TOKENS; num_ctx = [int]$Config.OLLAMA_NUM_CTX
  }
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
  # One tool-calling request. Returns @{ calls = @(@{name; args}); text; tokens }.
  param([Parameter(Mandatory)]$Settings, [Parameter(Mandatory)][string]$System,
        [Parameter(Mandatory)][string]$User, [Parameter(Mandatory)][object[]]$Tools, [bool]$Force = $true)
  $S = $Settings
  $calls = @(); $text = ''; $tokens = 0
  switch ($S.backend) {
    { $_ -eq 'openai' -or $_ -eq 'litellm' } {
      $url = if ($S.backend -eq 'openai') { "$($S.url)/chat/completions" } else { "$($S.url)/v1/chat/completions" }
      $body = [ordered]@{ model = $S.model
        messages = @([ordered]@{ role = 'system'; content = $System }, [ordered]@{ role = 'user'; content = $User })
        tools = @(Get-OpenAiTools $Tools); tool_choice = $(if ($Force) { 'required' } else { 'auto' }) }
      if ($S.backend -eq 'openai') { $body.max_completion_tokens = $S.max_tokens } else { $body.max_tokens = $S.max_tokens }
      $d = Invoke-ModelPost $S $url @{ Authorization = "Bearer $($S.key)" } $body
      $m = $d.choices[0].message
      if ($m.PSObject.Properties['tool_calls'] -and $m.tool_calls) {
        foreach ($c in $m.tool_calls) { $calls += ,([ordered]@{ name = [string]$c.function.name; args = (ConvertTo-FleetArgs $c.function.arguments) }) }
      }
      if ($m.PSObject.Properties['content'] -and $m.content) { $text = [string]$m.content }
      if ($d.PSObject.Properties['usage'] -and $d.usage) { $tokens = [int]$d.usage.prompt_tokens + [int]$d.usage.completion_tokens }
    }
    'anthropic' {
      $tc = if ($Force) { @{ type = 'any' } } else { @{ type = 'auto' } }
      $body = [ordered]@{ model = $S.model; max_tokens = $S.max_tokens; system = $System
        messages = @([ordered]@{ role = 'user'; content = $User })
        tools = @($Tools | ForEach-Object { [ordered]@{ name = $_.name; description = $_.description; input_schema = (Get-CleanSchema $_.parameters) } })
        tool_choice = $tc }
      $d = Invoke-ModelPost $S "$($S.url)/v1/messages" @{ 'x-api-key' = $S.key; 'anthropic-version' = '2023-06-01' } $body
      foreach ($b in @($d.content)) {
        if ($b.type -eq 'tool_use') { $calls += ,([ordered]@{ name = [string]$b.name; args = (ConvertTo-FleetArgs $b.input) }) }
        elseif ($b.type -eq 'text') { $text += [string]$b.text }
      }
      if ($d.stop_reason -eq 'max_tokens' -and -not $calls.Count) { throw 'reply cut off at LLM_MAX_TOKENS' }
      if ($d.PSObject.Properties['usage'] -and $d.usage) { $tokens = [int]$d.usage.input_tokens + [int]$d.usage.output_tokens }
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
  return @{ calls = @($calls); text = $text; tokens = $tokens }
}

Export-ModuleMember -Function Get-FleetModelSettings, Invoke-FleetModel, ConvertTo-FleetHashtable, Get-CleanSchema, Get-CallsFromText, Resolve-FleetToolName
