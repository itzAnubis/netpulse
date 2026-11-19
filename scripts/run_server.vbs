Set fso = CreateObject("Scripting.FileSystemObject")
Set WshShell = CreateObject("WScript.Shell")
scriptDir = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
WshShell.CurrentDirectory = scriptDir
pyExe = WshShell.ExpandEnvironmentStrings("%NETPULSE_PYTHON%")
If pyExe = "%NETPULSE_PYTHON%" Or pyExe = "" Then pyExe = "python"
WshShell.Run """" & pyExe & """ -m uvicorn api:app --host 0.0.0.0 --port 8000", 0, False
