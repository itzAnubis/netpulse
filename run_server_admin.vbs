' Launch the backend elevated so Windows Firewall policies can be applied.
Set Shell = CreateObject("Shell.Application")
Shell.ShellExecute "D:\python\Python314\python.exe", _
    "-m uvicorn api:app --host 0.0.0.0 --port 8000", _
    "d:\projects\network", "runas", 1
