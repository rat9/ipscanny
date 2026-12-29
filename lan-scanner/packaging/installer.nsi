; LAN Scanner setup: one file, one click, no administrator rights. GPLv2, see LICENSE.
; makensis -DVERSION=... -DFILES=<unpacked Windows build> -DICON=... -DOUT=... packaging/installer.nsi
Unicode true
Target amd64-unicode
SetCompressor /SOLID lzma
Name "LAN Scanner"
Caption "LAN Scanner ${VERSION}"
OutFile "${OUT}"
Icon "${ICON}"
UninstallIcon "${ICON}"
RequestExecutionLevel user
; The folder cannot be chosen, because the uninstaller deletes it completely
InstallDir "$LOCALAPPDATA\Programs\LAN Scanner"
AutoCloseWindow true
ShowInstDetails nevershow
ShowUninstDetails nevershow
XPStyle on
BrandingText " "
VIProductVersion "${VERSION}.0.0"
VIAddVersionKey "ProductName" "LAN Scanner"
VIAddVersionKey "FileDescription" "LAN Scanner setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "GPLv2, derived from Angry IP Scanner"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LAN Scanner"

; Windows does not delete a program that is running
!macro stopIfRunning un
Function ${un}stopIfRunning
	retry:
	ClearErrors
	Delete "$INSTDIR\runtime\bin\javaw.exe"
	IfErrors 0 done
	MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "LAN Scanner is still open. Please close it, then try again." /SD IDCANCEL IDRETRY retry
	Abort
	done:
FunctionEnd
!macroend
!insertmacro stopIfRunning ""
!insertmacro stopIfRunning "un."

Section
	Call stopIfRunning
	RMDir /r "$INSTDIR"
	SetOutPath "$INSTDIR"
	File /r "${FILES}/*"
	WriteUninstaller "$INSTDIR\Uninstall.exe"
	CreateShortcut "$SMPROGRAMS\LAN Scanner.lnk" "$INSTDIR\LAN Scanner.exe"
	WriteRegStr HKCU "${KEY}" "DisplayName" "LAN Scanner"
	WriteRegStr HKCU "${KEY}" "DisplayVersion" "${VERSION}"
	WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\LAN Scanner.exe"
	WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
	WriteRegDWORD HKCU "${KEY}" "NoModify" 1
	WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
	IfSilent +2
	Exec '"$INSTDIR\LAN Scanner.exe"'
SectionEnd

Section Uninstall
	Call un.stopIfRunning
	SetOutPath "$TEMP"
	Delete "$SMPROGRAMS\LAN Scanner.lnk"
	RMDir /r "$INSTDIR"
	DeleteRegKey HKCU "${KEY}"
SectionEnd
