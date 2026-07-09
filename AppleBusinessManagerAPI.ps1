<#
  Code taken from ABMPS by buckbanzai (https://www.powershellgallery.com/packages/ABMPS/1.4/Content/ABMPS.psd1)
  as not sure how trustworth ABMPS module is and wanted to understand how it works
#>
#region - Required components
#Requires -Module JWTPS
#endregion

#region - Parameters
[CmdletBinding()]
param (
  [Parameter(Mandatory = $true)]
  [ValidateNotNullOrEmpty()]
  [String]$ClientId,

  [Parameter(Mandatory = $true)]
  [ValidateNotNullOrEmpty()]
  [String]$PrivateKeyId,

  [Parameter(Mandatory = $true)]
  [ValidateNotNullOrEmpty()]
  [ValidateScript({Test-Path -Path $_ -PathType Leaf})]
  [String]$PrivateKeyFile,

  [Parameter(Mandatory = $false)]
  [ValidateNotNullOrEmpty()]
  [String]$SerialNumber
)
#endregion

#region - Functions
function Connect-AppleBusinessManager {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [String]$ClientId,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [String]$PrivateKey,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [String]$PrivateKeyId
  )

  # Attempt to use script values if not passed to function
  if (-Not $PSBoundParameters.ContainsKey("ClientId")) {
    $ClientId = $Script:ClientId
  }
  if (-Not $PSBoundParameters.ContainsKey("PrivateKeyId")) {
    $PrivateKeyId = $Script:PrivateKeyId
  }
  if (-Not $PSBoundParameters.ContainsKey("PrivateKey")) {
    $PrivateKey = $Script:PrivateKey
  }

  # Header
  $Header = @{
    kid = $Script:PrivateKeyId
  }

  # Jwt payload
  $Payload = @{
    aud = "https://account.apple.com/auth/oauth2/v2/token" 
    iss = $ClientId
    sub = $ClientId
    iat = ([System.DateTimeOffset]::Now).ToUnixTimeSeconds()
    exp = ([System.DateTimeOffset]::Now.AddMinutes(15)).ToUnixTimeSeconds()
    jti = [guid]::NewGuid()
  }

  # Create Jwt
  $Hashing = [jwtTypes+encryption]::SHA256
  $Signature = [jwtTypes+algorithm]::ECDsa
  $Algorithm = [jwtTypes+cryptographyType]::new($Signature, $Hashing)
  $JWT = New-JWT -Payload $Payload -Algorithm $Algorithm -Secret $PrivateKey -Header $Header
  
  # Body
  $Body = @{
    grant_type            = 'client_credentials'
    client_id             = $ClientId
    client_assertion      = $JWT
    client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    scope                 = 'business.api'
  }

  # Authenticate to ABM
  Write-Verbose -Message "Authenticating to Apple Business Manager"
  $Script:AuthResponse = Invoke-RestMethod -Method Post -Uri 'https://account.apple.com/auth/oauth2/token' -Body $Body -SkipHttpErrorCheck
  if ($Script:AuthResponse.error) {
    throw $Script:AuthResponse.Error
  }
  $Script:ExpiresAt = (Get-Date).AddSeconds($Script:AuthResponse.expires_in)
}

function Get-AppleBusinessManagerBearerToken {
  # Connect if we don't already have authorisation
  if (-Not $Script:AuthResponse) {
    try {
      Connect-AppleBusinessManager
    }
    catch {
      throw "Authorization has not been completed, use Connect-AppleBusinessManager first."
    }
  }

  # Renew access token if current one expires soon
  if ((Get-Date).AddMinutes(1) -ge $Script:ExpiresAt) {
    # Access token is approaching expiration, get a new access token
    Connect-AppleBusinessManager
  }

  # Return bearer token
  return ($Script:AuthResponse.access_token | ConvertTo-SecureString -AsPlainText -Force)
}

function Invoke-AppleBusinessManagerPagedApiRequest {
  param (
    [Parameter(Mandatory = $true)]
    [Uri]$Uri
  )

  # Get each page
  $Results = New-Object System.Collections.ArrayList
  while ($Uri) {
    Write-Verbose "Making request to $($Uri)"
    $Result = Invoke-RestMethod $Uri -Authentication Bearer -Token (Get-AppleBusinessManagerBearerToken) -MaximumRetryCount 1 -ErrorAction Stop
    $Results.AddRange(@($Result.data)) | Out-Null
    $Uri = $Result.links.next
  }

  # Return results
  return $Results
}

function Get-AppleBusinessManagerDevice {
  param (
    [Parameter(Mandatory = $true, ParameterSetName = 'Read')]
    [ValidateNotNullOrEmpty()]
    [String]$SerialNumber,

    [Parameter(Mandatory = $false, ParameterSetName = 'Read')]
    [Parameter(mandatory = $false, ParameterSetName = 'List')]
    [ValidateNotNullOrEmpty()]
    [String[]]$Fields,

    [Parameter(Mandatory = $false, ParameterSetName = 'Read')]
    [Parameter(Mandatory = $false, ParameterSetName = 'List')]
    [int]$Limit
  )

  # Determine base Uri to use
  $Uri = switch ($PSCmdlet.ParameterSetName) {
    'Read' { "https://api-business.apple.com/v1/orgDevices/$([System.Web.HttpUtility]::UrlEncode($SerialNumber))" }
    Default { "https://api-business.apple.com/v1/orgDevices" }
  }

  # Build Uri
  $UriBuilder = [System.UriBuilder]::new($Uri)
  $QueryString = [System.Web.HttpUtility]::ParseQueryString($UriBuilder.Query)
  if ($PSBoundParameters.ContainsKey('Fields')) {
    $QueryString.Set('fields[orgDevices]', $Fields -join ',')
  }
  if ($PSBoundParameters.ContainsKey('Limit')) {
    $QueryString.Set('limit', $Limit)
  }
  $UriBuilder.Query = $QueryString.ToString()
  return Invoke-AppleBusinessManagerPagedApiRequest -Uri $UriBuilder.Uri
}
#endregion

#region - Script
$PrivateKey = Get-Content -Path $PrivateKeyFile -Raw
Connect-AppleBusinessManager -ClientId $ClientId -PrivateKey $PrivateKey -PrivateKeyId $PrivateKeyId

if ($PSBoundParameters.ContainsKey("SerialNumber")) {
  Write-Verbose -Message "Getting $($SerialNumber) device..."
  $Devices = Get-AppleBusinessManagerDevice -SerialNumber $SerialNumber -Fields purchaseSourceId, assignedServer
}
else {
  Write-Verbose -Message "Getting all devices..."
  $Devices = Get-AppleBusinessManagerDevice -Limit 1000 # 1000 is the max to return in any one call
}
return $Devices
#endregion