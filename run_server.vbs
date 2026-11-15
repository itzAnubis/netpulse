Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "d:\projects\network"
WshShell.Run "D:\python\Python314\python.exe -m uvicorn api:app --host 0.0.0.0 --port 8000", 0, False
