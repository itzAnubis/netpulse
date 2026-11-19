' Launch the backend elevated so Windows Firewall policies can be applied.
Set fso = CreateObject("Scripting.FileSystemObject")
Set WshShell = CreateObject("WScript.Shell")
Set Shell = CreateObject("Shell.Application")
scriptDir = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
pyExe = WshShell.ExpandEnvironmentStrings("%NETPULSE_PYTHON%")
If pyExe = "%NETPULSE_PYTHON%" Or pyExe = "" Then pyExe = "python"
Shell.ShellExecute pyExe, _
    "-m uvicorn api:app --host 0.0.0.0 --port 8000", _
    scriptDir, "runas", 1
