#!/usr/bin/makensis
; Installeur Windows d'Aegis (NSIS).
; Construit par .github/workflows/release.yml : makensis /DVERSION=x.y.z /DBINDIR=... aegis.nsi
; Enregistrement du service Windows : reporté à W4 (`Aegis.exe install-service`), pas dans l'installeur.

!ifndef VERSION
  !define VERSION "0.0.0-dev"
!endif
!ifndef BINDIR
  !define BINDIR "..\..\target\release"
!endif
!ifndef PACKAGEDIR
  !define PACKAGEDIR "package"
!endif

!define NAME "Aegis"
!define PUBLISHER "Aegis contributors"
!define EXE "AegisDesktop.exe"

SetCompressor /SOLID lzma
Unicode true
RequestExecutionLevel admin

Name "${NAME} ${VERSION}"
OutFile "aegis-setup-${VERSION}.exe"
InstallDir "$PROGRAMFILES64\${NAME}"
InstallDirRegKey HKLM "Software\${PUBLISHER}\${NAME}" "InstallDir"

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

!ifndef ICON
  !define ICON "..\icons\aegis.ico"
!endif

Section "Install"
  SetOutPath "$INSTDIR"
  File /r "${PACKAGEDIR}\*.*"
  File "${ICON}"

  ; Raccourcis : l'application de bureau est le point d'entrée utilisateur.
  CreateShortCut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\aegis.ico" 0
  CreateShortCut "$DESKTOP\${NAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\aegis.ico" 0

  WriteRegStr HKLM "Software\${PUBLISHER}\${NAME}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}" "DisplayName" "${NAME} ${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}" "DisplayIcon" "$INSTDIR\aegis.ico"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
  ; N'efface que ce que l'installeur a posé : data\ (règles, quarantaine, réglages) est conservé.
  Delete "$INSTDIR\${EXE}"
  Delete "$INSTDIR\Aegis.exe"
  Delete "$INSTDIR\aegis.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\docs"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\CHANGELOG.md"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${NAME}.lnk"
  Delete "$DESKTOP\${NAME}.lnk"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}"
  DeleteRegKey HKLM "Software\${PUBLISHER}\${NAME}"
SectionEnd
