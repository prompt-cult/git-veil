Unicode True
!include LogicLib.nsh
!include StrFunc.nsh
${StrStr}
${StrRep}
${un.StrRep}

!ifndef VERSION
  !error "VERSION is required"
!endif
!ifndef BINARY_PATH
  !error "BINARY_PATH is required"
!endif
!ifndef OUTFILE
  !error "OUTFILE is required"
!endif

!define WM_SETTINGCHANGE 0x001A

Name "git-veil"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\git-veil"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "git-veil"
VIAddVersionKey /LANG=1033 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "CompanyName" "git-veil contributors"
VIAddVersionKey /LANG=1033 "FileDescription" "git-veil command-line secrets tool"
VIAddVersionKey /LANG=1033 "LegalCopyright" "MIT OR Apache-2.0"

Function BroadcastEnvironmentChange
  System::Call 'user32::SendMessageTimeout(i 0xffff, i ${WM_SETTINGCHANGE}, i 0, t "Environment", i 0, i 1000, *i .r0)'
FunctionEnd

Function un.BroadcastEnvironmentChange
  System::Call 'user32::SendMessageTimeout(i 0xffff, i ${WM_SETTINGCHANGE}, i 0, t "Environment", i 0, i 1000, *i .r0)'
FunctionEnd

Function AddToPath
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
  ${StrStr} $1 $0 "$INSTDIR"
  ${If} $1 == ""
    ${If} $0 == ""
      StrCpy $0 "$INSTDIR"
    ${Else}
      StrCpy $0 "$0;$INSTDIR"
    ${EndIf}
    WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path" $0
    Call BroadcastEnvironmentChange
  ${EndIf}
FunctionEnd

Function un.RemoveFromPath
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
  ${un.StrRep} $1 $0 ";$INSTDIR" ""
  ${un.StrRep} $1 $1 "$INSTDIR;" ""
  ${un.StrRep} $1 $1 "$INSTDIR" ""
  ${If} $1 != $0
    WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path" $1
    Call un.BroadcastEnvironmentChange
  ${EndIf}
FunctionEnd

Section "git-veil" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  File /oname=git-veil.exe "${BINARY_PATH}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\git-veil" "DisplayName" "git-veil"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\git-veil" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\git-veil" "Publisher" "git-veil contributors"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\git-veil" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\git-veil" "UninstallString" '"$INSTDIR\uninstall.exe"'
  Call AddToPath
SectionEnd

Section "Uninstall"
  Call un.RemoveFromPath
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\git-veil"
  Delete "$INSTDIR\git-veil.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
