
pipeline {

    agent any

    environment {

        VAULT_TOKEN = credentials('madhushree_vault')

        VAULT_ADDR  = 'https://hashicorpvault.com:8200'
        VAULT_PATH  = 'secret/data/DevOps/gitHub/CEtoken'
        VAULT_KEY   = 'CEtoken'

        GITHUB_API  = 'https://github.com/api/v3'

        CONFIG_FILE = 'D:\\DevSecOps\\Config\\organizationsCE.json'

        REPORT_BASE = 'D:\\DevSecOps\\Reports'

        REPO_CACHE  = 'D:\\DevSecOps\\RepositoryCE'

        PROCESSOR_API = 'http://localhost:8000/process'
        
        OWASP_DEP_CHECK = 'D:\\OWASP-dependency-check\\bin\\dependency-check.bat'

        OWASP_REPORT_BASE = 'D:\\DevSecOps\\DependencyReports'

        OWASP_PROCESSOR_API = 'http://localhost:8001/process'
		
		SEMGREP_REPORT_API = 'http://localhost:8000/send-report'

        OWASP_REPORT_API   = 'http://localhost:8001/send-report'
    }

    parameters {
		string(
			name: 'ORG_NAME',
			defaultValue: '',
			description: 'Organization Name'
		)
	}
	
    stages {

        stage('Clean Workspace') {

            steps {

                cleanWs(
                    deleteDirs: true,
                    disableDeferredWipeout: true
                )
            }
        }

        stage('Fetch GitHub Token') {

            steps {

                powershell '''

                    Write-Host ""
                    Write-Host "================================="
                    Write-Host "FETCHING GITHUB TOKEN"
                    Write-Host "================================="
					
					Write-Host "VAULT_ADDR: $env:VAULT_ADDR"
					Write-Host "VAULT_PATH: $env:VAULT_PATH"
					
					if ([string]::IsNullOrEmpty($env:VAULT_TOKEN)) {
						Write-Host "VAULT_TOKEN IS EMPTY"
					}
					else {
						Write-Host "VAULT_TOKEN PRESENT"
					}
					
					$vaultUri = "$env:VAULT_ADDR/v1/$env:VAULT_PATH"
					Write-Host "Vault URI: $vaultUri"
                    Write-Host "================================="
                    $headers = @{
                        "X-Vault-Token" = "$env:VAULT_TOKEN"
                    }

                    $vaultUri = "$env:VAULT_ADDR/v1/$env:VAULT_PATH"

                    $response = Invoke-RestMethod `
                        -Method Get `
                        -Uri $vaultUri `
                        -Headers $headers `
                        -UseBasicParsing

                    $githubToken = $response.data.data.$env:VAULT_KEY

                    if (-not $githubToken) {

                        Write-Error "GitHub token not found"

                        exit 1
                    }

                    Set-Content `
                        -Path github_token.txt `
                        -Value $githubToken

                    Write-Host "GitHub token fetched successfully"
                '''
            }
        }

        stage('Organization Scan') {

            steps {

                powershell '''
				    Write-Host "PowerShell Version: $($PSVersionTable.PSVersion)"
					
					Write-Host ""
					Write-Host "================================="
					Write-Host "DOTNET INFO"
					Write-Host "================================="
					
					dotnet --info

					Write-Host ""
					Write-Host "================================="
					Write-Host "ORG_NAME FROM JENKINS"
					Write-Host "================================="
					Write-Host $env:ORG_NAME


                    # =========================================
                    # UTF8 / SEMGREP CONFIG
                    # =========================================

                    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

                    $OutputEncoding = [System.Text.Encoding]::UTF8

                    $env:PYTHONIOENCODING = "utf-8"

                    $env:PYTHONUTF8 = "1"

                    $env:LC_ALL = "C.UTF-8"

                    $env:LANG = "C.UTF-8"

                    $env:SEMGREP_ENABLE_VERSION_CHECK = "0"

                    $env:SEMGREP_SEND_METRICS = "off"

                    $env:SEMGREP_APP_TELEMETRY_DISABLE = "1"

                    chcp 65001 > $null

                    # =========================================
                    # LOAD CONFIG
                    # =========================================

                    $organizations = Get-Content `
                        "$env:CONFIG_FILE" `
                        -Encoding UTF8 | ConvertFrom-Json

                    $githubToken = Get-Content github_token.txt
					
						function Send-ScanException {

							param(
								[string]$Org,
								[string]$Repo,
								[string]$ProjectName,
								[string]$Status,
								[string]$Reason
							)
						
							try {
						
								$body = @{
									organization       = $Org
									repository         = $Repo
									project_name       = $ProjectName
						
									scan_status        = $Status
									scan_failure_reason = $Reason
								} | ConvertTo-Json -Depth 10
						
								Invoke-RestMethod `
									-Method POST `
									-Uri "http://localhost:8001/process-scan-exception" `
									-ContentType "application/json" `
									-Body $body
						
								Write-Host "Scan Exception Recorded"
							}
							catch {
						
								Write-Host "Failed to save scan exception"
						
								Write-Host $_
							}
						}
					
						function Send-OutdatedPackages {

							param(
								[string]$Org,
								[string]$Repo,
								[string]$Branch,
								[string]$RepoFolder
							)					
							
							$packages = @()
						
							# =========================================
							# NPM / ANGULAR
							# =========================================
							
							$packageJsonFiles = Get-ChildItem `
								-Path $RepoFolder `
								-Filter "package.json" `
								-Recurse `
								-ErrorAction SilentlyContinue
							
							if ($packageJsonFiles.Count -gt 0)
							{
								Write-Host "Found $($packageJsonFiles.Count) package.json files"
							
								foreach ($pkg in $packageJsonFiles)
								{
									try
									{
										$projectFolder = $pkg.Directory.FullName
							
										Write-Host ""
										Write-Host "Collecting NPM outdated packages from:"
										Write-Host $projectFolder
							
										Push-Location $projectFolder
							
										$npmJson = npm outdated --json 2>$null
							
										Pop-Location
							
										if ($npmJson)
										{
											$npmData = $npmJson | ConvertFrom-Json
							
											$npmData.PSObject.Properties | ForEach-Object {
							
												$packages += @{
													organization    = $Org
													repository      = $Repo
													branch          = $Branch
													package_name    = $_.Name
													current_version = if ($null -ne $_.Value.current) { "$($_.Value.current)" } else { "" }
													latest_version  = if ($null -ne $_.Value.latest) { "$($_.Value.latest)" } else { "" }
													package_manager = "npm"
												}
											}
										}
									}
									catch
									{
										Write-Host "npm outdated failed for $projectFolder"
									}
								}
							}
							else
							{
								Write-Host "No package.json files found"
							}
							
							# =========================================
							# .NET
							#=========================================
							
							$csprojFiles = Get-ChildItem `
								-Path $RepoFolder `
								-Filter "*.csproj" `
								-Recurse `
								-ErrorAction SilentlyContinue
							
							if ($csprojFiles.Count -gt 0)
							{							
								Write-Host "Found $($csprojFiles.Count) .csproj files"
							    
								$slnFiles = Get-ChildItem `
								-Path $RepoFolder `
								-Filter "*.sln" `
								-Recurse `
								-ErrorAction SilentlyContinue
							
							if ($slnFiles.Count -gt 0)
							{
								foreach ($sln in $slnFiles)
								{
									Write-Host ""
									Write-Host "RESTORING SOLUTION:"
									Write-Host $sln.FullName
							
									dotnet restore $sln.FullName
									if ($LASTEXITCODE -ne 0)
									{
										Write-Warning "Solution restore failed: $($sln.FullName)"
										$global:LASTEXITCODE = 0
									}
								}
							}
							
							
							
								foreach ($proj in $csprojFiles)
								{
									try
									{
										Write-Host ""
										Write-Host "================================="
										Write-Host "PROJECT FOUND"
										Write-Host "================================="
										Write-Host $proj.FullName
							
										# Skip old package.config projects
										$projectDir = Split-Path $proj.FullName -Parent
										
										$packagesConfig = Join-Path `
											$proj.Directory.FullName `
											"packages.config"
										
										if (Test-Path $packagesConfig)
										{
											Write-Host "Skipping packages.config project"
										
											Send-ScanException `
												-Org $Org `
												-Repo $Repo `
												-ProjectName $proj.Name `
												-Status "UNSUPPORTED" `
												-Reason "Project uses packages.config. dotnet outdated supports only PackageReference."
										
											continue
										}
	
										Write-Host ""
										Write-Host "Running dotnet restore"
							
										$restoreOutput = dotnet restore `
											"$($proj.FullName)" `
											--verbosity quiet 2>&1
											
										Write-Host "RESTORE EXIT CODE = $LASTEXITCODE"
							
										Write-Host $restoreOutput
							
										if ($LASTEXITCODE -ne 0)
										{
											Write-Host ""
											Write-Host "RESTORE FAILED:"
											Write-Host $proj.FullName
										
											Write-Host ""
											Write-Host "RESTORE OUTPUT:"
											Write-Host $restoreOutput
											
											$global:LASTEXITCODE = 0
											
											Send-ScanException `
												-Org $Org `
												-Repo $Repo `
												-ProjectName $proj.Name `
												-Status "FAILED" `
												-Reason $restoreOutput
										
											continue
										}
										
						
										Write-Host ""
										Write-Host "Running dotnet outdated"
										Write-Host "LASTEXITCODE = $LASTEXITCODE"
							
										$dotnetJson = dotnet list `
											"$($proj.FullName)" `
											package `
											--outdated `
											--format json 2>&1
											
										Write-Host "DOTNET EXIT CODE = $LASTEXITCODE"
										
										$dotnetExitCode = $LASTEXITCODE

										if ($dotnetExitCode -ne 0)
										{
											Write-Warning "dotnet outdated not supported for this project"
										
											Send-ScanException `
												-Org $Org `
												-Repo $Repo `
												-ProjectName $proj.Name `
												-Status "FAILED" `
												-Reason $dotnetJson
										
											$global:LASTEXITCODE = 0
										
											continue
										}
							
										Write-Host ""
										Write-Host "DOTNET JSON:"
										Write-Host $dotnetJson
							
										if (-not $dotnetJson)
										{
											continue
										}
							
										try
										{
											$data = $dotnetJson | ConvertFrom-Json
										}
										catch
										{
											Write-Host ""
											Write-Host "INVALID DOTNET JSON"
											Write-Host $dotnetJson
										
											continue
										}
							
										foreach ($project in $data.projects)
										{
											foreach ($framework in $project.frameworks)
											{
												foreach ($pkg in $framework.topLevelPackages)
												{
													$packages += @{
														organization    = $Org
														repository      = $Repo
														branch          = $Branch
														package_name    = $pkg.id
														current_version = "$($pkg.resolvedVersion)"
														latest_version  = "$($pkg.latestVersion)"
														package_manager = "nuget"
													}
												}
											}
										}
									}
									catch
									{
										Write-Host ""
										Write-Host "FAILED PROJECT:"
										Write-Host $proj.FullName
										Write-Host $_
									}
										
								}
							}
							
						
							
							# =========================================
							# SEND TO API
							# =========================================
							
							Write-Host ""
							Write-Host "================================="
							Write-Host "FIRST NUGET RECORD"
							Write-Host "================================="
							
							$packages |
								Where-Object {
									$_.package_manager -eq "nuget"
								} |
								Select-Object -First 1 |
								ConvertTo-Json -Depth 20 
	
							Write-Host "Payload:"
							Write-Host ($packages | Select-Object -First 5 | ConvertTo-Json -Depth 20)
							
							if ($packages.Count -gt 0) {
							
								Write-Host ""
								Write-Host "Outdated package count: $($packages.Count)"
								$packages |
									Where-Object {
										[string]::IsNullOrWhiteSpace($_.current_version)
									} |
									Select-Object -First 10 |
									ConvertTo-Json -Depth 10
	
								try {
							
									$response = Invoke-RestMethod `
										-Method POST `
										-Uri "http://localhost:8001/process-outdated" `
										-ContentType "application/json" `
										-Body ($packages | ConvertTo-Json -Depth 20)
							
									Write-Host ""
									Write-Host "Process-Outdated Response:"
									Write-Host ($response | ConvertTo-Json -Depth 10)
							
								}
								catch {
							
									Write-Host ""
									Write-Host "================================="
									Write-Host "PROCESS-OUTDATED API FAILED"
									Write-Host "================================="
							
									Write-Host $_.Exception.Message
							
									if ($_.ErrorDetails) {
										Write-Host $_.ErrorDetails.Message
									}
							
									# Optional: continue scan without failing build
									# return
								}
							}
							else {
							
								Write-Host "No outdated packages found"
							
							}
					}


                    # =========================================
                    # DETERMINE SCAN FREQUENCY
                    # =========================================

                    $today = Get-Date

                    $scanFrequency = "daily"

                    if ($today.Day -eq 1) {

                        $scanFrequency = "monthly"
                    }
                    elseif ($today.DayOfWeek -eq "Sunday") {

                        $scanFrequency = "weekly"
                    }

                    Write-Host ""
                    Write-Host "================================="
                    Write-Host "SCAN FREQUENCY: $scanFrequency"
                    Write-Host "================================="

                    foreach ($orgConfig in $organizations.organizations) {

                        $org = $orgConfig.name
						
						$requestedOrg = $env:ORG_NAME

						Write-Host ""
						Write-Host "Requested Organization: $requestedOrg"
						Write-Host "Current Organization  : $org"
						
						if (
							$requestedOrg -and
							$requestedOrg.Trim() -ne "" -and
							$org -ne $requestedOrg
						) {
						
							Write-Host ""
							Write-Host "Skipping Organization: $org"
						
							continue
						}


                        if ($orgConfig.enabled -ne $true) {

                            Write-Host ""
                            Write-Host "Skipping Disabled Organization: $org"

                            continue
                        }

                        $excludedRepos = $orgConfig.exclude_repositories

                        $excludePatterns = $orgConfig.exclude_patterns

                        Write-Host ""
                        Write-Host "================================="
                        Write-Host "PROCESSING ORGANIZATION: $org"
                        Write-Host "================================="

                        $headers = @{
                            Authorization = "token $githubToken"
                            Accept        = "application/vnd.github.v3+json"
                        }

                        $page = 1

                        do {

                            $repoUrl = "$env:GITHUB_API/orgs/$org/repos?page=$page&per_page=100"

                            Write-Host ""
                            Write-Host "Fetching Repositories:"
                            Write-Host $repoUrl

                            $repos = Invoke-RestMethod `
                                -Method GET `
                                -Uri $repoUrl `
                                -Headers $headers

                            foreach ($repo in $repos) {

                                $repoName = $repo.name

                                # =========================================
                                # SKIP ARCHIVED
                                # =========================================

                                if ($repo.archived -eq $true) {

                                    Write-Host ""
                                    Write-Host "Skipping Archived Repo: $repoName"

                                    continue
                                }

                                # =========================================
                                # SKIP EXCLUDED REPOS
                                # =========================================

                                if ($excludedRepos -contains $repoName) {

                                    Write-Host ""
                                    Write-Host "Skipping Excluded Repository: $repoName"

                                    continue
                                }

                                # =========================================
                                # PATTERN EXCLUSIONS
                                # =========================================

                                $skipRepo = $false

                                foreach ($pattern in $excludePatterns) {

                                    if ($repoName -match $pattern) {

                                        Write-Host ""
                                        Write-Host "Skipping Repository Pattern:"
                                        Write-Host $repoName

                                        $skipRepo = $true
                                    }
                                }

                                if ($skipRepo) {

                                    continue
                                }

                                Write-Host ""
                                Write-Host "================================="
                                Write-Host "REPOSITORY: $repoName"
                                Write-Host "================================="

                                foreach ($branchConfig in $orgConfig.branches) {

                                    $branchName = $branchConfig.name
									
									
									# =========================================
									# OPTIONAL REPOSITORY FILTER
									# =========================================
								
									if ($branchConfig.repositories) {
								
										if ($branchConfig.repositories -notcontains $repoName) {
								
											Write-Host ""
											Write-Host "Skipping Repository '$repoName' for Branch '$branchName'"
											continue
										}
									}


                                    # =========================================
                                    # DETERMINE SCAN MODE
                                    # =========================================

                                    $scanMode = $branchConfig.scan_strategy.$scanFrequency
                                    

                                    Write-Host ""
                                    Write-Host "---------------------------------"
                                    Write-Host "BRANCH: $branchName"
                                    Write-Host "---------------------------------"

                                    Write-Host "Scan Mode: $scanMode"

                                    $repoFolder = "$env:REPO_CACHE\\$org\\$repoName\\$branchName"

                                    $cloneUrl = $repo.clone_url

                                    $cloneUrlWithToken = $cloneUrl.Replace(
                                        "https://",
                                        "https://$githubToken@"
                                    )

                                    $changedFiles = @()

                                    # =========================================
                                    # FIRST TIME CLONE
                                    # =========================================

                                    if (!(Test-Path "$repoFolder\\.git")) {

                                        Write-Host ""
                                        Write-Host "FIRST TIME CLONE"

                                        git clone `
                                            --branch $branchName `
                                            $cloneUrlWithToken `
                                            $repoFolder 2>$null

                                        $scanMode = "full"
                                    }
                                    else {

                                        Write-Host ""
                                        Write-Host "UPDATING REPOSITORY"

                                        Push-Location $repoFolder

                                        try {
										
										    Write-Host "STEP-1 : reset"

                                            git reset --hard 2>$null
											
											
											Write-Host "STEP-2 : clean"

                                            git clean -fd 2>$null
											
											Write-Host "STEP-3 : fetch"

                                            #git fetch --all --prune 2>$null
											
											$env:GIT_TERMINAL_PROMPT="0"
											$env:GCM_INTERACTIVE="Never"
											$env:GIT_ASKPASS="echo"
											
											git config --global credential.helper ""
											
											$fetchHead = Join-Path $repoFolder ".git\\FETCH_HEAD"

											if(Test-Path $fetchHead)
											{
												try
												{
													Remove-Item $fetchHead -Force
													Write-Host "Removed stale FETCH_HEAD"
												}
												catch
												{
													Write-Host "FETCH_HEAD currently locked"
												}
											}
											
											git `
												-c credential.helper= `
												fetch origin $branchName --prune
											
											if($LASTEXITCODE -ne 0)
											{
												throw "git fetch failed"
											}
											
											Write-Host "STEP-4 : branch"

                                            $branchExists = git branch -r `
                                                | Select-String "origin/$branchName"

                                            if (-not $branchExists) {

                                                Write-Host ""
                                                Write-Host "Branch does not exist:"
                                                Write-Host $branchName

                                                Pop-Location

                                                continue
                                            }
											
											Write-Host "STEP-5 : checkout"

                                            git checkout -f $branchName 2>$null
											
											Write-Host "STEP-6 : reset origin"

                                            git reset --hard origin/$branchName 2>$null
											
											Write-Host "STEP-7 : rev-list"

                                            $commitCount = (
											
											    git rev-list --count HEAD
                                            )
											
											Write-Host "STEP-8 : completed"

                                            if ([int]$commitCount -lt 2) {

                                                Write-Host ""
                                                Write-Host "Insufficient git history"

                                                $scanMode = "full"
                                            }
                                            else {
												
                                                $changedFiles = git diff `
												--name-only `
												HEAD~1 `
												HEAD `
												| Where-Object {

													$fullPath = Join-Path $repoFolder $_

													try {
														Test-Path -LiteralPath $fullPath
													}
													catch {
														Write-Host "Invalid path from git diff: $_"
														$false
													}
												} `
												| ForEach-Object {
													Join-Path $repoFolder $_
												}
                                            }
                                        }
                                        catch {

                                            Write-Host ""
                                            Write-Host "Repository corrupted. Re-cloning."

                                            Pop-Location

                                            Remove-Item `
                                                -Path $repoFolder `
                                                -Recurse `
                                                -Force `
                                                -ErrorAction SilentlyContinue

                                            git clone `
                                                --branch $branchName `
                                                $cloneUrlWithToken `
                                                $repoFolder 2>$null

                                            $scanMode = "full"
                                        }

                                        Pop-Location
                                    }

                                    # =========================================
                                    # VALIDATE REPOSITORY
                                    # =========================================

                                    if (!(Test-Path "$repoFolder\\.git")) {

                                        Write-Host ""
                                        Write-Host "Repository clone failed"

                                        continue
                                    }

                                    # =========================================
                                    # REPORT PATH
                                    # =========================================

                                    $dateString = Get-Date -Format "dd-MM-yyyy"

                                    $reportFolder = "$env:REPORT_BASE\\$dateString\\$org\\$repoName\\$branchName"

                                    New-Item `
                                        -ItemType Directory `
                                        -Path $reportFolder `
                                        -Force | Out-Null

                                    $reportFile = "$reportFolder\\semgrep-report.json"
									
									# =========================================
                                    # DIFFERENTIAL VALIDATION
                                    # =========================================
									
                                    $skipSemgrep = $false

									if (
										$scanMode -eq "differential" `
										-and `
										$changedFiles.Count -eq 0
									) {
									
										Write-Host ""
										Write-Host "No valid changed files detected"
										Write-Host "Skipping Semgrep scan only."
									
										$skipSemgrep = $true
									}									

                                    Write-Host ""
                                    Write-Host "================================="
                                    Write-Host "RUNNING SEMGREP"
                                    Write-Host "================================="
									
									if (-not $skipSemgrep) {
				

                                    # =========================================
                                    # SEMGREP EXECUTABLE
                                    # =========================================

                                    $semgrepCmd = "C:\\Program Files\\Python313\\Scripts\\semgrep.exe"

                                    # =========================================
                                    # SEMGREP ARGUMENTS
                                    # =========================================

                                    $semgrepArgs = @(

                                        "scan",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\csharp",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\javascript",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\typescript",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\java",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\yaml",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\dockerfile",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\terraform",

                                        "--config", "D:\\SemgrepRules\\semgrep-rules\\generic",

                                        "--json",

                                        "--metrics=off",

                                        "--jobs", "2",

                                        "--timeout", "300",

                                        "--max-memory", "4096",

                                        "--max-target-bytes", "5000000",

                                        "--exclude", "node_modules",

                                        "--exclude", "dist",

                                        "--exclude", "build",

                                        "--exclude", "obj",

                                        "--exclude", "bin",

                                        "--exclude", "packages",

                                        "--exclude", "vendor",

                                        "--exclude", "coverage",

                                        "--exclude", ".next",

                                        "--exclude", "out",

                                        "--exclude", "target",

                                        "--exclude", "logs",

                                        "--exclude", "tmp",

                                        "--exclude", "temp",

                                        "--exclude", "wwwroot",

                                        "--exclude", "assets",

                                        "--exclude", "generated",

                                        "--exclude", "migrations",

                                        "--exclude", "docs",

                                        "--exclude", "test-results",

                                        "--exclude", "*.min.js",

                                        "--exclude", "*.bundle.js",

                                        "--exclude", "*.map",

                                        "--exclude", "*.dll",

                                        "--exclude", "*.exe",

                                        "--exclude", "*.zip",

                                        "--exclude", "*.png",

                                        "--exclude", "*.jpg",

                                        "--exclude", "*.jpeg",

                                        "--exclude", "*.gif",

                                        "--output", "$reportFile"
                                    )

                                    # =========================================
                                    # FULL / DIFFERENTIAL
                                    # =========================================

									if ($scanMode -eq "full") {

										$semgrepArgs += "$repoFolder"
									}
									else {

										Write-Host "Changed Files Count = $($changedFiles.Count)"

										if ($changedFiles.Count -gt 100) {

											Write-Host "Too many changed files. Falling back to repository scan."

											$semgrepArgs += "$repoFolder"
										}
										else {

											$semgrepArgs += $changedFiles
										}
									}

                                    # =========================================
                                    # DEBUG COMMAND
                                    # =========================================

                                    Write-Host ""
                                    Write-Host "================================="
                                    Write-Host "SEMGREP COMMAND"
                                    Write-Host "================================="

                                    Write-Host $semgrepCmd

                                    Write-Host ($semgrepArgs -join " ")

                                    # =========================================
                                    # RUN SEMGREP
                                    # =========================================

                                    try {

                                        $semgrepOutput = & $semgrepCmd @semgrepArgs 2>&1

                                        $semgrepExitCode = $LASTEXITCODE
                                    }
                                    catch {

                                        Write-Host ""
                                        Write-Host "================================="
                                        Write-Host "SEMGREP EXCEPTION"
                                        Write-Host "================================="

                                        Write-Host $_

                                        $semgrepExitCode = 999
                                    }

                                    Write-Host ""
                                    Write-Host "================================="
                                    Write-Host "SEMGREP OUTPUT"
                                    Write-Host "================================="

                                    Write-Host $semgrepOutput

                                    # =========================================
                                    # FAILURE
                                    # =========================================

                                    if ($semgrepExitCode -ne 0) {

                                        Write-Host ""
                                        Write-Host "================================="
                                        Write-Host "SEMGREP FAILED"
                                        Write-Host "================================="

                                        Write-Host "Exit Code: $semgrepExitCode"

                                        continue
                                    }

                                    # =========================================
                                    # REPORT VALIDATION
                                    # =========================================

                                    if (!(Test-Path "$reportFile")) {

                                        Write-Host ""
                                        Write-Host "Report not generated"

                                        continue
                                    }

                                    $reportSize = (
                                        Get-Item "$reportFile"
                                    ).Length

                                    if ($reportSize -eq 0) {

                                        Write-Host ""
                                        Write-Host "Empty report generated"

                                        continue
                                    }

                                    Write-Host ""
                                    Write-Host "================================="
                                    Write-Host "SEMGREP SCAN COMPLETED"
                                    Write-Host "================================="

                                    Write-Host ""
                                    Write-Host "Report Generated:"
                                    Write-Host $reportFile

                                    # =========================================
                                    # SEND TO PROCESSOR
                                    # =========================================

                                    Write-Host ""
                                    Write-Host "================================="
                                    Write-Host "SENDING REPORT TO PROCESSOR"
                                    Write-Host "================================="

                                    $processorBody = @{
                                        organization = $org
                                        repository   = $repoName
                                        branch       = $branchName
                                        scan_mode    = $scanMode
                                        report_file  = $reportFile
                                    } | ConvertTo-Json -Depth 5

                                    try {

                                        $processorResponse = Invoke-RestMethod `
                                            -Method POST `
                                            -Uri "$env:PROCESSOR_API" `
                                            -ContentType "application/json" `
                                            -Body $processorBody

                                        Write-Host ""
                                        Write-Host "================================="
                                        Write-Host "PROCESSOR RESPONSE"
                                        Write-Host "================================="

                                        Write-Host (
                                            $processorResponse `
                                            | ConvertTo-Json -Depth 5
                                        )
                                    }
                                    catch {

                                        Write-Host ""
                                        Write-Host "================================="
                                        Write-Host "PROCESSOR FAILED"
                                        Write-Host "================================="

                                        Write-Host $_
                                    }
									}
									else {
									
										Write-Host ""
										Write-Host "================================="
										Write-Host "SEMGREP SKIPPED"
										Write-Host "================================="
									}
									
									# =========================================
									# OWASP DEPENDENCY CHECK
									# =========================================
									
									Write-Host ""
									Write-Host "================================="
									Write-Host "RUNNING OWASP DEPENDENCY CHECK"
									Write-Host "================================="
									
									$owaspReportFolder = "$env:OWASP_REPORT_BASE\\$dateString\\$org\\$repoName\\$branchName"
									
									New-Item `
										-ItemType Directory `
										-Path $owaspReportFolder `
										-Force | Out-Null
									
									$env:JAVA_OPTS = "-Danalyzer.node.audit.enabled=false -Danalyzer.yarn.audit.enabled=false"
									
									$RetireJsFile = "D:\\OWASP-dependency-check\\data\\jsrepository.json"
									
									try {
									
										& "$env:OWASP_DEP_CHECK" `
											--project "$repoName" `
											--scan "$repoFolder" `
											--format JSON `
											--out "$owaspReportFolder" `
											--nvdApiKey "$env:NVD_API_KEY" `
											--enableExperimental `
											--disableArchive `
											--disableOssIndex `
											--disableCentral `
											--exclude "**\\bin\\*" `
											--exclude "**\\obj\\*" `
											--exclude "**\\node_modules\\*" 
									
										$owaspExitCode = $LASTEXITCODE
									}
									catch {
									
										Write-Host ""
										Write-Host "OWASP EXCEPTION"
									
										Write-Host $_
									
										$owaspExitCode = 999
									}
									
									$owaspReportFile = Join-Path `
									$owaspReportFolder `
									"dependency-check-report.json"
									
									if (($owaspExitCode -ne 0) -and (Test-Path $RetireJsFile)) {

										Write-Host ""
										Write-Host "RetireJS update failed."
										Write-Host "Retrying with cached data..."
									
										& "$env:OWASP_DEP_CHECK" `
											--project "$repoName" `
											--scan "$repoFolder" `
											--format JSON `
											--out "$owaspReportFolder" `
											--nvdApiKey "$env:NVD_API_KEY" `
											--enableExperimental `
											--disableArchive `
											--disableOssIndex `
											--disableCentral `
											--noupdate `
											--exclude "**\\bin\\*" `
											--exclude "**\\obj\\*" `
											--exclude "**\\node_modules\\*"
											
										$owaspExitCode = $LASTEXITCODE
									}
								
									if (Test-Path $owaspReportFile) {
									
										$reportSize = (
											Get-Item $owaspReportFile
										).Length
									
										if ($reportSize -gt 0) {
									
											Write-Host ""
											Write-Host "================================="
											Write-Host "OWASP REPORT GENERATED"
											Write-Host "================================="
									
											Write-Host $owaspReportFile
											
											Write-Host ""
											Write-Host "================================="
											Write-Host "COLLECTING OUTDATED LIBRARIES"
											Write-Host "================================="
											
											Send-OutdatedPackages `
												-Org $org `
												-Repo $repoName `
												-Branch $branchName `
												-RepoFolder $repoFolder
									
											if ($owaspExitCode -ne 0) {
									
												Write-Host ""
												Write-Host "WARNING:"
												Write-Host "Dependency Check returned exit code $owaspExitCode"
												Write-Host "but report was generated successfully."
												
											   $global:LASTEXITCODE = 0	
									
											}
									
										}
										else {
									
											Write-Host ""
											Write-Host "================================="
											Write-Host "OWASP REPORT EMPTY"
											Write-Host "================================="
									
											continue
										}
									
									}
									else {
									
										Write-Host ""
										Write-Host "================================="
										Write-Host "OWASP REPORT NOT GENERATED"
										Write-Host "================================="
									
										continue
									}
									
								
									Write-Host ""
									Write-Host "================================="
									Write-Host "SENDING OWASP REPORT"
									Write-Host "================================="
									
									$owaspBody = @{
										organization = $org
										repository   = $repoName
										branch       = $branchName
										scan_type    = "OWASP"
										report_file  = $owaspReportFile
									} | ConvertTo-Json -Depth 5
									
									try {
									
										$owaspResponse = Invoke-RestMethod `
											-Method POST `
											-Uri "$env:OWASP_PROCESSOR_API" `
											-ContentType "application/json" `
											-Body $owaspBody
									
										Write-Host (
											$owaspResponse |
											ConvertTo-Json -Depth 5
										)
									}
									catch {
									
										Write-Host ""
										Write-Host "================================="
										Write-Host "OWASP PROCESSOR FAILED"
										Write-Host "================================="
									
										Write-Host $_
									}
                                }
                            }

                            $page++

                        } while ($repos.Count -gt 0)
						
						Write-Host ""
						Write-Host "================================="
						Write-Host "SENDING SEMGREP REPORT"
						Write-Host "================================="
						
						$semgrepReportBody = @{
							organization = $org
							mail_to      = $orgConfig.mailRecipients.to
							mail_cc      = $orgConfig.mailRecipients.cc
						} | ConvertTo-Json -Depth 10
						
						try {
						
							$semgrepReportResponse = Invoke-RestMethod `
								-Method POST `
								-Uri "$env:SEMGREP_REPORT_API" `
								-ContentType "application/json" `
								-Body $semgrepReportBody
						
							Write-Host (
								$semgrepReportResponse |
								ConvertTo-Json -Depth 5
							)
						}
						catch {
						
							Write-Host ""
							Write-Host "SEMGREP REPORT FAILED"
						
							Write-Host $_
						}
						
						Write-Host ""
						Write-Host "================================="
						Write-Host "SENDING OWASP REPORT"
						Write-Host "================================="
						
						$owaspReportBody = @{
							organization = $org
							mail_to      = $orgConfig.mailRecipients.to
							mail_cc      = $orgConfig.mailRecipients.cc
						} | ConvertTo-Json -Depth 10
							
						try {
						
							$owaspReportResponse = Invoke-RestMethod `
								-Method POST `
								-Uri "$env:OWASP_REPORT_API" `
								-ContentType "application/json" `
								-Body $owaspReportBody
						
							Write-Host (
								$owaspReportResponse |
								ConvertTo-Json -Depth 5
							)
						}
						catch {
						
							Write-Host ""
							Write-Host "OWASP REPORT FAILED"
						
							Write-Host $_
						}
                    }
					Write-Host ""
					Write-Host "================================="
					Write-Host "FINAL EXIT STATUS"
					Write-Host "================================="
					Write-Host "LASTEXITCODE = $LASTEXITCODE"
					
					$global:LASTEXITCODE = 0
					
					exit 0
					
				'''
            }
        }
    }

    post {

        always {

            cleanWs(
                deleteDirs: true,
                disableDeferredWipeout: true
            )
        }
    }
}

