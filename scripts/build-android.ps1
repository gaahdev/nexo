<#
.SYNOPSIS
  NEXO Android Build & Verification Script (APK & AAB)
.DESCRIPTION
  Verifies TypeScript compilation, runs E2EE & Mobile unit tests, and executes Gradle
  to generate debug/release APK and Android App Bundle (AAB) when the Android SDK is present.
#>

param(
  [ValidateSet("verify", "debug-apk", "release-apk", "release-aab")]
  [string]$Target = "verify"
)

$ErrorActionPreference = "Stop"
Write-Host "=== NEXO ANDROID BUILD & SECURITY PIPELINE ===" -ForegroundColor Cyan

Push-Location "$PSScriptRoot\..\mobile"
try {
  Write-Host "[1/3] Validando tipagem TypeScript do aplicativo Mobile..." -ForegroundColor Green
  npx tsc --noEmit

  Write-Host "[2/3] Executando suíte de testes criptográficos e de segurança Mobile..." -ForegroundColor Green
  npm test

  if ($Target -ne "verify") {
    if (-not $env:ANDROID_HOME -and -not $env:ANDROID_SDK_ROOT) {
      Write-Warning "ANDROID_HOME / ANDROID_SDK_ROOT não detectado nas variáveis de ambiente. Configure o Android SDK para compilar o binário APK/AAB via Gradle."
      exit 0
    }
    Push-Location "android"
    try {
      if ($Target -eq "debug-apk") {
        Write-Host "[3/3] Compilando APK de Desenvolvimento (assembleDebug)..." -ForegroundColor Green
        .\gradlew.bat assembleDebug
      } elseif ($Target -eq "release-apk") {
        Write-Host "[3/3] Compilando APK de Release Assinado (assembleRelease)..." -ForegroundColor Green
        .\gradlew.bat assembleRelease
      } elseif ($Target -eq "release-aab") {
        Write-Host "[3/3] Compilando Android App Bundle para Google Play (bundleRelease)..." -ForegroundColor Green
        .\gradlew.bat bundleRelease
      }
    } finally {
      Pop-Location
    }
  } else {
    Write-Host "[3/3] Verificação de compilação e testes concluída com sucesso." -ForegroundColor Green
  }
} finally {
  Pop-Location
}
