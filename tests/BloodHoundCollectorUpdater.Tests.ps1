BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'BloodHoundCollectorUpdater.psm1') -Force
}

Describe 'ConvertTo-BhVersion' {
    It 'parses prefixed and decorated semantic versions' {
        (ConvertTo-BhVersion 'v3.1.0').ToString(3) | Should -Be '3.1.0'
        (ConvertTo-BhVersion '2.15.0+build.7').ToString(3) | Should -Be '2.15.0'
    }

    It 'rejects invalid versions' {
        { ConvertTo-BhVersion 'latest' } | Should -Throw
    }
}

Describe 'Get-BhSignatureHeaders' {
    It 'matches the documented chained HMAC algorithm' {
        $headers = Get-BhSignatureHeaders `
            -Method GET `
            -RequestUri '/api/v2/kennel/enterprise-manifest' `
            -TokenId '00000000-0000-0000-0000-000000000000' `
            -TokenKey 'test-secret' `
            -RequestDate '2026-09-08T17:30:00.000Z'

        $headers.Authorization | Should -Be 'bhesignature 00000000-0000-0000-0000-000000000000'
        $headers.RequestDate | Should -Be '2026-09-08T17:30:00.000Z'
        $headers.Signature | Should -Be 'X0cM8HISYBZnB3680Gw4HAtbgohlfKyoUm27s+sTfwE='
    }
}

Describe 'Resolve-BhApiUri' {
    It 'allows tenant-relative API paths' {
        $resolved = Resolve-BhApiUri `
            -BaseUri 'https://example.bloodhoundenterprise.io' `
            -Uri '/api/version'
        $resolved.AbsoluteUri | Should -Be 'https://example.bloodhoundenterprise.io/api/version'
    }

    It 'refuses cross-origin URLs to prevent credential disclosure' {
        {
            Resolve-BhApiUri `
                -BaseUri 'https://example.bloodhoundenterprise.io' `
                -Uri 'https://attacker.example/file.zip'
        } | Should -Throw '*different origin*'
    }

    It 'refuses plaintext HTTP' {
        {
            Resolve-BhApiUri `
                -BaseUri 'https://example.bloodhoundenterprise.io' `
                -Uri 'http://example.bloodhoundenterprise.io/api/version'
        } | Should -Throw '*HTTPS*'
    }
}

Describe 'Manifest selection' {
    BeforeAll {
        $script:Releases = @(
            [pscustomobject]@{
                version = 'v2.14.0'
                version_meta = [pscustomobject]@{ prerelease = '' }
                release_assets = @()
            },
            [pscustomobject]@{
                version = 'v2.16.0-beta.1'
                version_meta = [pscustomobject]@{ prerelease = 'beta.1' }
                release_assets = @()
            },
            [pscustomobject]@{
                version = 'v2.15.0'
                version_meta = [pscustomobject]@{ prerelease = '' }
                release_assets = @(
                    [pscustomobject]@{
                        name = 'SharpHoundEnterpriseService_v2.15.0_windows_x86.zip'
                        os = 'windows'
                        arch = 'x86'
                        download_url = '/api/v2/kennel/download/sh.zip'
                        checksum_download_url = '/api/v2/kennel/download/sh.zip.sha256'
                    }
                )
            }
        )
    }

    It 'selects the newest stable release without trusting array order' {
        $release = Select-BhCollectorRelease -Releases $script:Releases
        $release.version | Should -Be 'v2.15.0'
    }

    It 'uses the x86 SharpHound Enterprise package on amd64 Windows' {
        $release = Select-BhCollectorRelease -Releases $script:Releases
        $asset = Select-BhCollectorAsset `
            -Release $release `
            -Collector SharpHound `
            -Architecture amd64
        $asset.arch | Should -Be 'x86'
    }

    It 'handles omitted optional metadata by using the asset name' {
        $release = [pscustomobject]@{
            version = 'v3.1.0'
            release_assets = @(
                [pscustomobject]@{
                    name = 'AzureHoundEnterprise_v3.1.0_windows_amd64.zip'
                    download_url = '/api/v2/kennel/download/ah.zip'
                    checksum_download_url = '/api/v2/kennel/download/ah.zip.sha256'
                }
            )
        }

        (Select-BhCollectorRelease -Releases @($release)).version | Should -Be 'v3.1.0'
        $asset = Select-BhCollectorAsset `
            -Release $release `
            -Collector AzureHound `
            -Architecture amd64
        $asset.name | Should -Be 'AzureHoundEnterprise_v3.1.0_windows_amd64.zip'
    }
}

Describe 'Checksum parsing' {
    It 'accepts common sha256sum output' {
        $hash = 'A' * 64
        Get-BhSha256FromText "$hash  package.zip" | Should -Be $hash.ToLowerInvariant()
    }

    It 'rejects malformed checksum content' {
        { Get-BhSha256FromText 'not-a-checksum' } | Should -Throw
    }
}

Describe 'Package validation' {
    It 'downloads, verifies, extracts, and validates a signed SharpHound package' {
        $sourceInstaller = Join-Path $script:Root 'SHSetup-v2.13.0.exe'
        $packageSource = Join-Path $TestDrive 'package-source'
        $archivePath = Join-Path $TestDrive 'SharpHoundEnterpriseService_v2.13.0_windows_x86.zip'
        $stagePath = Join-Path $TestDrive 'package-stage'
        $null = New-Item -ItemType Directory -Path $packageSource
        Copy-Item -LiteralPath $sourceInstaller -Destination $packageSource
        Compress-Archive -Path (Join-Path $packageSource '*') -DestinationPath $archivePath
        $archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash

        InModuleScope BloodHoundCollectorUpdater -Parameters @{
            SourceArchive = $archivePath
            SourceHash = $archiveHash
            Stage = $stagePath
        } {
            param($SourceArchive, $SourceHash, $Stage)

            Mock Invoke-BhApiRequest {
                if ($Uri -like '*.sha256') {
                    Set-Content -LiteralPath $OutFile -Value "$SourceHash  package.zip"
                }
                else {
                    Copy-Item -LiteralPath $SourceArchive -Destination $OutFile
                }
            }

            $asset = [pscustomobject]@{
                name = 'SharpHoundEnterpriseService_v2.13.0_windows_x86.zip'
                download_url = '/api/v2/kennel/download/package.zip'
                checksum_download_url = '/api/v2/kennel/download/package.zip.sha256'
            }
            $package = Receive-BhCollectorPackage `
                -BaseUri 'https://example.bloodhoundenterprise.io' `
                -TokenId 'token-id' `
                -TokenKey 'token-key' `
                -Asset $asset `
                -Collector SharpHound `
                -StagingDirectory $Stage `
                -AllowedPublisher 'Specter Ops, Inc.'

            Test-Path -LiteralPath $package.ExecutablePath | Should -BeTrue
            $package.ArchiveSha256 | Should -Be $SourceHash.ToLowerInvariant()
            Should -Invoke Invoke-BhApiRequest -Times 2 -Exactly
        }
    }
}

Describe 'Logging' {
    AfterEach {
        Set-BhLogFile -Path $null
    }

    It 'appends timestamped, levelled lines to the configured log file' {
        $logPath = Join-Path $TestDrive 'logs\Updater-test.log'
        Set-BhLogFile -Path $logPath

        Write-BhLog 'first message'
        Write-BhLog -Level Error 'second message'

        $lines = @(Get-Content -LiteralPath $logPath)
        $lines.Count | Should -Be 2
        $lines[0] | Should -Match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}.* \[INFO   \] first message$'
        $lines[1] | Should -Match '\[ERROR  \] second message$'
    }

    It 'does nothing when no log file is configured' {
        Set-BhLogFile -Path $null
        { Write-BhLog 'not written' } | Should -Not -Throw
        Get-BhLogFile | Should -BeNullOrEmpty
    }
}

Describe 'Update disposition' {
    It 'does not downgrade a newer installed collector' {
        Get-BhUpdateDisposition `
            -InstalledVersion ([version] '3.2.0') `
            -AvailableVersion ([version] '3.1.0') | Should -Be 'NewerInstalled'
    }

    It 'detects equal and older versions' {
        Get-BhUpdateDisposition `
            -InstalledVersion ([version] '3.1.0') `
            -AvailableVersion ([version] '3.1.0') | Should -Be 'UpToDate'
        Get-BhUpdateDisposition `
            -InstalledVersion ([version] '3.0.0') `
            -AvailableVersion ([version] '3.1.0') | Should -Be 'UpdateAvailable'
    }
}

Describe 'Updater state' {
    It 'uses hash-bound state when a binary reports a different embedded version' {
        $binaryPath = Join-Path $TestDrive 'stateful.exe'
        $statePath = Join-Path $TestDrive 'state.json'
        Set-Content -LiteralPath $binaryPath -Value 'collector-binary' -NoNewline
        $hash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
        [pscustomobject]@{
            SharpHound = [pscustomobject]@{
                version = '2.15.0'
                executable = $binaryPath
                sha256 = $hash
            }
        } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statePath

        InModuleScope BloodHoundCollectorUpdater -Parameters @{
            Binary = $binaryPath
            State = $statePath
        } {
            param($Binary, $State)
            Mock Get-BhFileVersion { [version] '2.13.0' }

            $version = Get-BhInstalledVersion `
                -Collector SharpHound `
                -ExecutablePath $Binary `
                -StatePath $State

            $version.ToString(3) | Should -Be '2.15.0'
            Should -Invoke Get-BhFileVersion -Times 0 -Exactly
        }
    }
}

Describe 'SharpHound unattended update' {
    It 'uses the documented silent flags and verifies service health and version' {
        $testDirectory = Join-Path $TestDrive 'sharp-update'
        $installedPath = Join-Path $TestDrive 'SHDelegator.exe'
        $installerPath = Join-Path $TestDrive 'SHSetup-v2.15.0.exe'
        Set-Content -LiteralPath $installedPath -Value 'installed'
        Set-Content -LiteralPath $installerPath -Value 'installer'

        InModuleScope BloodHoundCollectorUpdater -Parameters @{
            InstalledPath = $installedPath
            InstallerPath = $installerPath
            WorkPath = $testDirectory
        } {
            param($InstalledPath, $InstallerPath, $WorkPath)

            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Get-BhInstalledVersion { [version] '2.13.0' }
            Mock Receive-BhCollectorPackage {
                [pscustomobject]@{ ExecutablePath = $InstallerPath }
            }
            Mock Stop-BhCollectorService {}
            Mock Start-Process { [pscustomobject]@{ ExitCode = 0 } }
            Mock Start-BhCollectorService {}
            Mock Get-BhServiceExecutablePath { $InstalledPath }
            Mock Get-BhFileVersion { [version] '2.15.0' }
            Mock Set-BhUpdaterState {}

            $release = [pscustomobject]@{ version = 'v2.15.0' }
            $asset = [pscustomobject]@{ name = 'SharpHoundEnterprise.zip' }
            $result = Invoke-BhSharpHoundUpdate `
                -Release $release `
                -Asset $asset `
                -BaseUri 'https://example.bloodhoundenterprise.io' `
                -TokenId 'token-id' `
                -TokenKey 'token-key' `
                -ExecutablePath $InstalledPath `
                -ServiceName SHDelegator `
                -WorkingDirectory $WorkPath `
                -StatePath (Join-Path $WorkPath 'state.json') `
                -AllowedPublisher 'Specter Ops, Inc.' `
                -ServiceTimeoutSec 10

            $result.Action | Should -Be 'Updated'
            Should -Invoke Stop-BhCollectorService -Times 1 -Exactly
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {
                $ArgumentList -contains '/VERYSILENT' -and
                $ArgumentList -contains '/SUPPRESSMSGBOXES' -and
                $ArgumentList -contains '/FORCECLOSEAPPLICATIONS' -and
                ($ArgumentList -join ' ') -match '/LOG='
            }
            Should -Invoke Start-BhCollectorService -Times 1 -Exactly
            Should -Invoke Set-BhUpdaterState -Times 1 -Exactly
        }
    }
}

Describe 'AzureHound rollback' {
    It 'restores the previous executable when the updated service does not start' {
        $testDirectory = Join-Path $TestDrive 'azure-rollback'
        $null = New-Item -ItemType Directory -Path $testDirectory
        $installedPath = Join-Path $testDirectory 'azurehound.exe'
        $downloadedPath = Join-Path $testDirectory 'downloaded-azurehound.exe'
        Set-Content -LiteralPath $installedPath -Value 'old-binary' -NoNewline
        Set-Content -LiteralPath $downloadedPath -Value 'new-binary' -NoNewline
        $newHash = (Get-FileHash -LiteralPath $downloadedPath -Algorithm SHA256).Hash.ToLowerInvariant()

        InModuleScope BloodHoundCollectorUpdater -Parameters @{
            InstalledPath = $installedPath
            DownloadedPath = $downloadedPath
            NewHash = $newHash
            WorkPath = $testDirectory
        } {
            param($InstalledPath, $DownloadedPath, $NewHash, $WorkPath)

            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Get-BhInstalledVersion { [version] '3.0.0' }
            Mock Receive-BhCollectorPackage {
                [pscustomobject]@{
                    ExecutablePath = $DownloadedPath
                    BinarySha256 = $NewHash
                }
            }
            Mock Assert-BhAuthenticodeSignature {}
            Mock Stop-BhCollectorService {}
            Mock Get-BhFileVersion { [version] '3.1.0' }
            $script:startAttempt = 0
            Mock Start-BhCollectorService {
                $script:startAttempt++
                if ($script:startAttempt -eq 1) {
                    throw 'simulated service startup failure'
                }
            }

            $release = [pscustomobject]@{ version = 'v3.1.0' }
            $asset = [pscustomobject]@{ name = 'AzureHoundEnterprise.zip' }
            {
                Invoke-BhAzureHoundUpdate `
                    -Release $release `
                    -Asset $asset `
                    -BaseUri 'https://example.bloodhoundenterprise.io' `
                    -TokenId 'token-id' `
                    -TokenKey 'token-key' `
                    -ExecutablePath $InstalledPath `
                    -ServiceName AzureHound `
                    -WorkingDirectory $WorkPath `
                    -StatePath (Join-Path $WorkPath 'state.json') `
                    -AllowedPublisher 'Specter Ops, Inc.' `
                    -ServiceTimeoutSec 10 `
                    -BackupRetentionCount 2
            } | Should -Throw '*simulated service startup failure*'

            Get-Content -LiteralPath $InstalledPath -Raw | Should -Be 'old-binary'
            Should -Invoke Start-BhCollectorService -Times 2 -Exactly
        }
    }

    It 'restarts the original service when backup creation fails' {
        $testDirectory = Join-Path $TestDrive 'azure-before-replacement'
        $null = New-Item -ItemType Directory -Path $testDirectory
        $installedPath = Join-Path $testDirectory 'azurehound.exe'
        $downloadedPath = Join-Path $testDirectory 'downloaded-azurehound.exe'
        Set-Content -LiteralPath $installedPath -Value 'old-binary' -NoNewline
        Set-Content -LiteralPath $downloadedPath -Value 'new-binary' -NoNewline
        $newHash = (Get-FileHash -LiteralPath $downloadedPath -Algorithm SHA256).Hash.ToLowerInvariant()

        InModuleScope BloodHoundCollectorUpdater -Parameters @{
            InstalledPath = $installedPath
            DownloadedPath = $downloadedPath
            NewHash = $newHash
            WorkPath = $testDirectory
        } {
            param($InstalledPath, $DownloadedPath, $NewHash, $WorkPath)

            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Get-BhInstalledVersion { [version] '3.0.0' }
            Mock Receive-BhCollectorPackage {
                [pscustomobject]@{
                    ExecutablePath = $DownloadedPath
                    BinarySha256 = $NewHash
                }
            }
            Mock Stop-BhCollectorService {}
            Mock Move-Item { throw 'simulated backup failure' } -ParameterFilter {
                $LiteralPath -eq $InstalledPath
            }
            Mock Start-BhCollectorService {}

            $release = [pscustomobject]@{ version = 'v3.1.0' }
            $asset = [pscustomobject]@{ name = 'AzureHoundEnterprise.zip' }
            {
                Invoke-BhAzureHoundUpdate `
                    -Release $release `
                    -Asset $asset `
                    -BaseUri 'https://example.bloodhoundenterprise.io' `
                    -TokenId 'token-id' `
                    -TokenKey 'token-key' `
                    -ExecutablePath $InstalledPath `
                    -ServiceName AzureHound `
                    -WorkingDirectory $WorkPath `
                    -StatePath (Join-Path $WorkPath 'state.json') `
                    -AllowedPublisher 'Specter Ops, Inc.' `
                    -ServiceTimeoutSec 10 `
                    -BackupRetentionCount 2
            } | Should -Throw '*simulated backup failure*'

            Test-Path -LiteralPath $InstalledPath | Should -BeTrue
            Should -Invoke Start-BhCollectorService -Times 1 -Exactly
        }
    }
}

Describe 'Check-only orchestration' {
    It 'checks both collectors without creating the working directory or downloading packages' {
        $testDirectory = Join-Path $TestDrive 'check-only'
        $sharpHoundPath = Join-Path $TestDrive 'SHDelegator.exe'
        $azureHoundPath = Join-Path $TestDrive 'azurehound.exe'
        Set-Content -LiteralPath $sharpHoundPath -Value 'sharp'
        Set-Content -LiteralPath $azureHoundPath -Value 'azure'

        InModuleScope BloodHoundCollectorUpdater -Parameters @{
            WorkPath = $testDirectory
            SharpPath = $sharpHoundPath
            AzurePath = $azureHoundPath
        } {
            param($WorkPath, $SharpPath, $AzurePath)

            Mock Invoke-BhApiRequest {
                if ($Uri -eq '/api/version') {
                    return [pscustomobject]@{
                        data = [pscustomobject]@{
                            API = [pscustomobject]@{ current_version = 'v2' }
                        }
                    }
                }

                return [pscustomobject]@{
                    data = [pscustomobject]@{
                        sharphound_enterprise = @(
                            [pscustomobject]@{
                                version = 'v2.15.0'
                                version_meta = [pscustomobject]@{ prerelease = '' }
                                release_assets = @(
                                    [pscustomobject]@{
                                        name = 'SharpHoundEnterpriseService_v2.15.0_windows_x86.zip'
                                        os = 'windows'
                                        arch = 'x86'
                                        download_url = '/api/v2/kennel/download/sh.zip'
                                        checksum_download_url = '/api/v2/kennel/download/sh.zip.sha256'
                                    }
                                )
                            }
                        )
                        azurehound_enterprise = @(
                            [pscustomobject]@{
                                version = 'v3.1.0'
                                version_meta = [pscustomobject]@{ prerelease = '' }
                                release_assets = @(
                                    [pscustomobject]@{
                                        name = 'AzureHoundEnterprise_v3.1.0_windows_amd64.zip'
                                        os = 'windows'
                                        arch = 'amd64'
                                        download_url = '/api/v2/kennel/download/ah.zip'
                                        checksum_download_url = '/api/v2/kennel/download/ah.zip.sha256'
                                    }
                                )
                            }
                        )
                    }
                }
            }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Get-BhInstalledVersion { [version] '1.0.0' }
            Mock Receive-BhCollectorPackage {
                throw 'Packages must not be downloaded in check-only mode.'
            }

            $result = Invoke-BloodHoundCollectorUpdate `
                -BloodHoundUrl 'https://example.bloodhoundenterprise.io' `
                -TokenId 'token-id' `
                -TokenKey 'token-key' `
                -SharpHoundPath $SharpPath `
                -AzureHoundPath $AzurePath `
                -WorkingDirectory $WorkPath `
                -CheckOnly

            $result.Count | Should -Be 2
            $result.Action | Should -Be @('UpdateAvailable', 'UpdateAvailable')
            Test-Path -LiteralPath $WorkPath | Should -BeFalse
            Should -Invoke Receive-BhCollectorPackage -Times 0 -Exactly
        }
    }

    It 'reports one collector failure and still processes the other collector' {
        InModuleScope BloodHoundCollectorUpdater {
            Mock Invoke-BhApiRequest {
                if ($Uri -eq '/api/version') {
                    return [pscustomobject]@{
                        data = [pscustomobject]@{
                            API = [pscustomobject]@{ current_version = 'v2' }
                        }
                    }
                }

                $sharpAsset = [pscustomobject]@{
                    name = 'SharpHoundEnterpriseService_v2.15.0_windows_x86.zip'
                    os = 'windows'
                    arch = 'x86'
                    download_url = '/api/v2/kennel/download/sh.zip'
                    checksum_download_url = '/api/v2/kennel/download/sh.zip.sha256'
                }
                $azureAsset = [pscustomobject]@{
                    name = 'AzureHoundEnterprise_v3.1.0_windows_amd64.zip'
                    os = 'windows'
                    arch = 'amd64'
                    download_url = '/api/v2/kennel/download/ah.zip'
                    checksum_download_url = '/api/v2/kennel/download/ah.zip.sha256'
                }
                return [pscustomobject]@{
                    data = [pscustomobject]@{
                        sharphound_enterprise = @(
                            [pscustomobject]@{
                                version = 'v2.15.0'
                                release_assets = @($sharpAsset)
                            }
                        )
                        azurehound_enterprise = @(
                            [pscustomobject]@{
                                version = 'v3.1.0'
                                release_assets = @($azureAsset)
                            }
                        )
                    }
                }
            }
            Mock Invoke-BhSharpHoundUpdate { throw 'simulated SharpHound failure' }
            Mock Invoke-BhAzureHoundUpdate {
                [pscustomobject]@{
                    Collector = 'AzureHound'
                    Action = 'UpToDate'
                }
            }

            $result = Invoke-BloodHoundCollectorUpdate `
                -BloodHoundUrl 'https://example.bloodhoundenterprise.io' `
                -TokenId 'token-id' `
                -TokenKey 'token-key' `
                -SharpHoundPath 'C:\SHService\SHDelegator.exe' `
                -AzureHoundPath 'C:\AzureHound\azurehound.exe' `
                -CheckOnly

            $result.Count | Should -Be 2
            $result[0].Collector | Should -Be 'SharpHound'
            $result[0].Action | Should -Be 'Failed'
            $result[0].Error | Should -Be 'simulated SharpHound failure'
            $result[1].Collector | Should -Be 'AzureHound'
            $result[1].Action | Should -Be 'UpToDate'
            Should -Invoke Invoke-BhAzureHoundUpdate -Times 1 -Exactly
        }
    }
}

Describe 'Bundled SharpHound installer' {
    It 'is the expected signed Specter Ops v2.13.0 installer' {
        $installer = Join-Path $script:Root 'SHSetup-v2.13.0.exe'
        Test-Path -LiteralPath $installer | Should -BeTrue
        (Get-BhFileVersion -Path $installer).ToString(3) | Should -Be '2.13.0'
        {
            Assert-BhAuthenticodeSignature -Path $installer -AllowedPublisher 'Specter Ops, Inc.'
        } | Should -Not -Throw
    }
}
