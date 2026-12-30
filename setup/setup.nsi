; NetMonitor-Setup für alle Benutzer dieses PCs. Bauen mit setup.bat
Unicode true
SetCompressor /SOLID lzma
!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh
!include WinVer.nsh
!include FileFunc.nsh
!define VERSION "1.1.5"
!ifdef TEST ; Probelauf ohne Adminrechte und ohne Spuren im System
  !define ROOT HKCU
  !define KEY "Software\NetMonitorSetupTest"
  !define CONTEXT current
  !define LINK "NetMonitor Setup-Test"
  RequestExecutionLevel user
  OutFile "${OUT}"
!else
  !define ROOT HKLM
  !define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetMonitor"
  !define CONTEXT all
  !define LINK "NetMonitor"
  RequestExecutionLevel admin
  OutFile "..\dist\NetMonitor-Setup.exe"
!endif
Name "NetMonitor"
BrandingText "NetMonitor ${VERSION}"
InstallDir "$PROGRAMFILES64\NetMonitor"
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "NetMonitor"
VIAddVersionKey FileDescription "NetMonitor Setup"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey LegalCopyright ""
!define MUI_ICON "..\res\icon.ico"
!define MUI_UNICON "..\res\icon.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "NetMonitor wird für alle Benutzer dieses PCs installiert.$\r$\n$\r$\nFalls NetMonitor gerade läuft, beende es bitte vorher: Rechtsklick auf das Symbol neben der Uhr, dann Beenden."
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "NetMonitor starten"
!define MUI_FINISHPAGE_RUN_FUNCTION Launch
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE German

!macro WAITCLOSED ; eine laufende EXE lässt sich nicht zum Schreiben öffnen
  ${If} ${FileExists} "$INSTDIR\NetMonitor.exe"
    StrCpy $9 0
    ${Do}
      ClearErrors
      FileOpen $0 "$INSTDIR\NetMonitor.exe" a
      ${IfNot} ${Errors}
        FileClose $0
        ${Break}
      ${EndIf}
      ${If} ${Silent} ; beim Update beendet sich NetMonitor gerade selbst
      ${AndIf} $9 < 60
        IntOp $9 $9 + 1
        Sleep 500
        ${Continue}
      ${EndIf}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "NetMonitor läuft noch. Bitte beenden: Rechtsklick auf das Symbol neben der Uhr, dann Beenden." /SD IDCANCEL IDRETRY +3
      SetErrorLevel 2
      Abort "NetMonitor läuft noch."
    ${Loop}
  ${EndIf}
!macroend
!macro UNLOADDRIVER ; nur den eigenen Treiber entladen, andere Programme nutzen ihn vielleicht auch
  ReadRegStr $1 HKLM "SYSTEM\CurrentControlSet\Services\WinDivert" "ImagePath"
  ${If} $1 == "\??\$INSTDIR\windivert\WinDivert64.sys"
    nsExec::Exec '"$WINDIR\System32\sc.exe" stop WinDivert'
    Pop $0
    nsExec::Exec '"$WINDIR\System32\sc.exe" delete WinDivert'
    Pop $0
  ${EndIf}
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "NetMonitor braucht Windows 10 oder 11 mit 64 Bit." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegStr $0 ${ROOT} "${KEY}" "InstallLocation"
  ${If} $0 != ""
  ${AndIf} $INSTDIR == "$PROGRAMFILES64\NetMonitor"
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd
Function .onVerifyInstDir ; immer ein eigener Ordner
  ${GetFileName} "$INSTDIR" $0
  ${If} $0 != "NetMonitor"
    StrCpy $INSTDIR "$INSTDIR\NetMonitor"
  ${EndIf}
FunctionEnd
Function Launch
  !ifdef TEST
    FileOpen $0 "$INSTDIR\gestartet.txt" w
    FileWrite $0 "$2"
    FileClose $0
  !else
    ${If} $2 == "=tray" ; war vor dem Update nur neben der Uhr zu sehen
      Exec '"$INSTDIR\NetMonitor.exe" --autostart'
    ${Else}
      Exec '"$INSTDIR\NetMonitor.exe"'
    ${EndIf}
  !endif
FunctionEnd

Function Npcap ; aktuelle Version von npcap.com holen, falls sie fehlt oder veraltet ist
  InitPluginsDir
  File "/oname=$PLUGINSDIR\npcap.ps1" "npcap.ps1"
  !define PS '"$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\npcap.ps1"'
  DetailPrint "Npcap wird geprüft …"
  nsExec::ExecToStack '${PS} -Look'
  Pop $0
  Pop $1
  StrCpy $2 $1 5
  ${If} $2 == "aktue"
    DetailPrint "Npcap ist aktuell."
    Return
  ${EndIf}
  StrCpy $2 $1 3
  ${If} $2 == "alt"
    MessageBox MB_YESNO|MB_ICONQUESTION "Auf diesem PC ist eine ältere Version des Treibers Npcap installiert. Jetzt aktualisieren?" IDYES get
    Return
  ${ElseIf} $0 != 0
  ${AndIf} ${FileExists} "$WINDIR\System32\Npcap\wpcap.dll" ; ohne Internet genügt die vorhandene Version
    Return
  ${EndIf}
  get:
  DetailPrint "Npcap wird geladen. Danach öffnet sich der Installer von Npcap …"
  !ifdef TEST
    nsExec::ExecToStack '${PS} -Dry'
  !else
    nsExec::ExecToStack '${PS}'
  !endif
  Pop $0
  Pop $1
  DetailPrint "Npcap: $1"
  ${If} $0 != 0
    MessageBox MB_YESNO|MB_ICONEXCLAMATION "Npcap ließ sich nicht automatisch laden. NetMonitor braucht diesen kostenlosen Treiber zum Anzeigen der Verbindungen. Seite npcap.com jetzt öffnen?" IDNO +2
    ExecShell open "https://npcap.com/#download"
  ${EndIf}
FunctionEnd

Section "NetMonitor" Main
  SectionIn RO
  SetShellVarContext ${CONTEXT}
  SetRegView 64
  !insertmacro WAITCLOSED
  !ifndef TEST ; DNS-Dienst anhalten; Windows benutzt so lange wieder den alten DNS-Server
    ${If} ${FileExists} "$INSTDIR\netmonitor-dns.exe"
      DetailPrint "DNS-Dienst wird angehalten …"
      nsExec::Exec '"$INSTDIR\netmonitor-dns.exe" halt'
      Pop $0
    ${EndIf}
  !endif
  SetOutPath "$INSTDIR"
  File /r /x windivert "..\dist\NetMonitor\*"
  !ifndef TEST
    !insertmacro UNLOADDRIVER ; NetMonitor lädt ihn bei Bedarf selbst wieder
  !endif
  SetOutPath "$INSTDIR\windivert" ; ist der Treiber trotzdem noch gesperrt, bleibt die vorhandene Datei ohne Rückfrage; sie ist seit 1.0.0 dieselbe
  SetOverwrite try
  File "..\dist\NetMonitor\windivert\*"
  SetOverwrite on
  SetOutPath "$INSTDIR"
  !ifndef TEST ; startet nur, wenn der Dienst vorher lief
    nsExec::Exec '"$INSTDIR\netmonitor-dns.exe" resume'
    Pop $0
  !endif
  WriteUninstaller "$INSTDIR\Deinstallieren.exe"
  CreateShortcut "$SMPROGRAMS\${LINK}.lnk" "$INSTDIR\NetMonitor.exe"
  WriteRegStr ${ROOT} "${KEY}" "DisplayName" "NetMonitor"
  WriteRegStr ${ROOT} "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr ${ROOT} "${KEY}" "DisplayIcon" "$INSTDIR\NetMonitor.exe"
  WriteRegStr ${ROOT} "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr ${ROOT} "${KEY}" "UninstallString" '"$INSTDIR\Deinstallieren.exe"'
  WriteRegStr ${ROOT} "${KEY}" "QuietUninstallString" '"$INSTDIR\Deinstallieren.exe" /S'
  WriteRegDWORD ${ROOT} "${KEY}" "NoModify" 1
  WriteRegDWORD ${ROOT} "${KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD ${ROOT} "${KEY}" "EstimatedSize" $0
  ${IfNot} ${Silent} ; der freie Npcap-Installer lässt sich nur sichtbar ausführen
    Call Npcap
  ${EndIf}
  ${GetParameters} $1
  ClearErrors
  ${GetOptions} $1 "/UPDATE" $2
  ${IfNot} ${Errors}
    Call Launch
  ${EndIf}
SectionEnd
Section /o "Symbol auf dem Desktop" Desk
  SetShellVarContext ${CONTEXT}
  CreateShortcut "$DESKTOP\${LINK}.lnk" "$INSTDIR\NetMonitor.exe"
SectionEnd

Section Uninstall
  SetShellVarContext ${CONTEXT}
  SetRegView 64
  !insertmacro WAITCLOSED
  !ifndef TEST
    ${If} ${FileExists} "$INSTDIR\netmonitor-dns.exe"
      DetailPrint "DNS-Dienst wird entfernt, der alte DNS-Server kommt zurück …"
      nsExec::Exec '"$INSTDIR\netmonitor-dns.exe" uninstall'
      Pop $0
      ${If} $0 != 0 ; ohne den alten DNS-Server gäbe es danach kein Internet
        MessageBox MB_ICONSTOP "Der alte DNS-Server ließ sich nicht zurückholen. NetMonitor bleibt deshalb installiert. Stelle DNS am Netzwerkadapter auf automatisch und versuche es dann noch einmal." /SD IDOK
        SetErrorLevel 2
        Abort "DNS-Einstellung nicht zurückgesetzt."
      ${EndIf}
    ${EndIf}
    nsExec::Exec '"$WINDIR\System32\schtasks.exe" /delete /f /tn "${TASK}"'
    Pop $0
    !insertmacro UNLOADDRIVER
  !endif
  !include "${LIST}"
  Delete "$INSTDIR\Deinstallieren.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${LINK}.lnk"
  Delete "$DESKTOP\${LINK}.lnk"
  DeleteRegKey ${ROOT} "${KEY}"
SectionEnd
