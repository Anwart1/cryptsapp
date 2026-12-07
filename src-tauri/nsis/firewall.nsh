!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="CryptsApp P2P"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="CryptsApp P2P" dir=in action=allow program="$INSTDIR\cryptsapp.exe" enable=yes profile=private,domain'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="CryptsApp P2P Out" dir=out action=allow program="$INSTDIR\cryptsapp.exe" enable=yes profile=private,domain'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="CryptsApp P2P"'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="CryptsApp P2P Out"'
!macroend
