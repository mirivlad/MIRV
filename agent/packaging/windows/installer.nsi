Unicode true
!include LogicLib.nsh
!include WinVer.nsh
!include x64.nsh
!include FileFunc.nsh
ManifestSupportedOS all
RequestExecutionLevel admin
SetCompressor zlib
SilentInstall silent
AutoCloseWindow true
ShowInstDetails nevershow

!ifndef PAYLOAD_DIR
  !error "PAYLOAD_DIR is required"
!endif
!ifndef OUTPUT_FILE
  !error "OUTPUT_FILE is required"
!endif
!ifndef EXPECTED_VERSION
  !error "EXPECTED_VERSION is required"
!endif
!ifndef MODERN_SHA256
  !error "MODERN_SHA256 is required"
!endif
!ifndef MODERN_SIZE
  !error "MODERN_SIZE is required"
!endif
!ifndef LEGACY_SHA256
  !error "LEGACY_SHA256 is required"
!endif
!ifndef LEGACY_SIZE
  !error "LEGACY_SIZE is required"
!endif
!ifndef PLACEHOLDER_FILE
  !error "PLACEHOLDER_FILE is required"
!endif

Name "MIRV Agent"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\MIRV\Agent"
BrandingText "MIRV"
UninstallText "Uninstall MIRV Agent"

Var SelectedAgent
Var SelectedArtifact
Var SelectedSHA256
Var SelectedSize
Var PrivatePayload
Var BootstrapPath
Var ArgUrl
Var ArgKey
Var ArgOrg
Var ArgDepartment
Var ArgLocation
Var ArgRevoke

Function .onInit
  ${GetParameters} $R0
  ${GetOptions} $R0 "/BOOTSTRAP=" $BootstrapPath
  ${GetOptions} $R0 "/URL=" $ArgUrl
  ${GetOptions} $R0 "/KEY=" $ArgKey
  ${GetOptions} $R0 "/ORG=" $ArgOrg
  ${GetOptions} $R0 "/DEPARTMENT=" $ArgDepartment
  ${GetOptions} $R0 "/LOCATION=" $ArgLocation
  ${GetOptions} $R0 "/REVOKE=" $ArgRevoke
FunctionEnd

Section "Install MIRV Agent"
  SetShellVarContext all
  InitPluginsDir
  StrCpy $PrivatePayload "$PLUGINSDIR\payload"
  CreateDirectory "$PrivatePayload"
  nsExec::ExecToStack /OEM '"$SYSDIR\icacls.exe" "$PrivatePayload" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'
  Pop $0
  Pop $1
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "MIRV Agent cannot protect its temporary payload."
    SetErrorLevel $0
    Abort
  ${EndIf}
  SetOutPath "$PrivatePayload"
  SetCompress auto
  File /oname=mirv-agent-modern.exe "${PAYLOAD_DIR}/mirv-agent-windows-amd64.exe"
  File /oname=mirv-agent-legacy.exe "${PAYLOAD_DIR}/mirv-agent-windows-legacy-amd64.exe"
  SetCompress off
  File /oname=bootstrap.json "${PLACEHOLDER_FILE}"
  SetCompress auto

  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "MIRV Agent supports only x64 Windows."
    SetErrorLevel 2
    Abort
  ${EndIf}

  ${If} ${AtLeastWin10}
    StrCpy $SelectedAgent "$PrivatePayload\mirv-agent-modern.exe"
    StrCpy $SelectedArtifact "windows-amd64"
    StrCpy $SelectedSHA256 "${MODERN_SHA256}"
    StrCpy $SelectedSize "${MODERN_SIZE}"
  ${ElseIf} ${AtLeastWin7}
    StrCpy $SelectedAgent "$PrivatePayload\mirv-agent-legacy.exe"
    StrCpy $SelectedArtifact "windows-legacy-amd64"
    StrCpy $SelectedSHA256 "${LEGACY_SHA256}"
    StrCpy $SelectedSize "${LEGACY_SIZE}"
  ${Else}
    MessageBox MB_ICONSTOP "This Windows version is not supported by MIRV Agent."
    SetErrorLevel 2
    Abort
  ${EndIf}

  ${If} $BootstrapPath != ""
    nsExec::ExecToStack /OEM '"$SelectedAgent" install --bootstrap "$BootstrapPath"'
    Pop $0
    Pop $1
  ${ElseIf} $ArgUrl != ""
  ${AndIf} $ArgKey != ""
    ; The explicit URL/KEY command-line fallback has no console window.
    nsExec::ExecToStack /OEM '"$SelectedAgent" install --url "$ArgUrl" --key "$ArgKey" --org "$ArgOrg" --department "$ArgDepartment" --location "$ArgLocation"'
    Pop $0
    Pop $1
  ${Else}
    StrCpy $BootstrapPath "$PrivatePayload\bootstrap.json"
    nsExec::ExecToStack /OEM '"$SelectedAgent" install --bootstrap "$BootstrapPath"'
    Pop $0
    Pop $1
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "MIRV Agent installation failed."
    SetErrorLevel $0
    Abort
  ${EndIf}

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MIRVAgent" "DisplayName" "MIRV Agent"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MIRVAgent" "DisplayVersion" "${EXPECTED_VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MIRVAgent" "Publisher" "MIRV"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MIRVAgent" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteUninstaller "$INSTDIR\uninstall.exe"
  SetErrorLevel 0
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  ${GetParameters} $R0
  ${GetOptions} $R0 "/REVOKE=" $ArgRevoke
  ${IfNot} ${FileExists} "$INSTDIR\mirv-agent.exe"
    nsExec::ExecToLog /OEM '"$SYSDIR\sc.exe" delete MirvAgent'
    Pop $0
    ${If} $0 != 0
    ${AndIf} $0 != 1060
      MessageBox MB_ICONSTOP "MIRV Agent uninstallation failed: cannot remove the MirvAgent service." /SD IDOK
      SetErrorLevel $0
      Abort
    ${EndIf}
  ${Else}
    ${If} $ArgRevoke != ""
      nsExec::ExecToLog /OEM '"$INSTDIR\mirv-agent.exe" uninstall --credentials revoke --remove-binary'
    ${Else}
      nsExec::ExecToLog /OEM '"$INSTDIR\mirv-agent.exe" uninstall --credentials preserve --remove-binary'
    ${EndIf}
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP "MIRV Agent uninstallation failed; service or local data may remain." /SD IDOK
      SetErrorLevel $0
      Abort
    ${EndIf}
  ${EndIf}
  Delete "$INSTDIR\mirv-agent.exe"
  Delete "$INSTDIR\mirv-agent.exe.previous"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MIRVAgent"
SectionEnd
